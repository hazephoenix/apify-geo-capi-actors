#!/usr/bin/env python3
"""
Apify Store Zero-Proxy Actor #5: `dmarc-spf-dkim-email-deliverability-auditor` (`src/main.py`).
Pure stdlib Cloudflare DNS-over-HTTPS (DoH) bulk auditor for DMARC, SPF (RFC 7208 10-lookup check),
DKIM selectors, MX mail provider fingerprinting, BIMI, and MTA-STS.
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

UA = "AgentGate-Deliverability-Auditor/1.0 (+https://github.com/hazephoenix/agent-gate)"
D28_RE = re.compile(r"(huay\s*yai|huayyai|villas-huayyai)", re.IGNORECASE)
DEFAULT_DKIM_SELECTORS = ("google", "selector1", "selector2", "k1", "s1", "s2", "kl", "kl2", "default", "mail")


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def normalize_domain(raw: str) -> str:
    s = (raw or "").strip().lower()
    if "://" in s:
        s = urllib.parse.urlsplit(s).hostname or ""
    else:
        s = s.split("/", 1)[0].split(":", 1)[0]
    s = s.strip(".").lstrip("www.")
    if not s or "." not in s or not re.match(r"^[a-z0-9.-]{3,253}$", s):
        raise ValueError(f"Invalid domain: {raw}")
    return s


def doh_query(name: str, rtype: str = "TXT", timeout: float = 5.0) -> list[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(64_000).decode("utf-8", errors="ignore"))
        if int(data.get("Status", 0)) != 0:
            return []
        answers = data.get("Answer") or []
        out: list[str] = []
        for a in answers:
            val = str(a.get("data") or "").strip()
            if rtype.upper() == "TXT":
                # Join quoted multi-chunk TXT strings cleanly
                val = "".join(re.findall(r'"([^"]*)"', val)) or val.strip('"')
            if val:
                out.append(val)
        return out
    except Exception:
        return []


def detect_mx_provider(mx_records: list[str]) -> str:
    joined = " ".join(mx_records).lower()
    if not joined:
        return "None / No MX"
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace"
    if "outlook.com" in joined or "protection.outlook.com" in joined:
        return "Microsoft 365"
    if "pphosted.com" in joined or "proofpoint" in joined:
        return "Proofpoint"
    if "mimecast" in joined:
        return "Mimecast"
    if "cloudflare.net" in joined:
        return "Cloudflare Email"
    if "zoho." in joined:
        return "Zoho Mail"
    if "protonmail." in joined:
        return "Proton Mail"
    if "messagingengine.com" in joined:
        return "Fastmail"
    if "amazonses.com" in joined:
        return "Amazon SES"
    return "Custom / Other SMTP"


def count_spf_lookups(spf_record: str) -> int:
    # RFC 7208: include, a, mx, ptr, exists, redirect each consume 1+ DNS lookup (max 10)
    tokens = spf_record.lower().split()
    count = 0
    for tok in tokens[1:]:
        clean = tok.lstrip("+-~?")
        if clean.startswith(("include:", "exists:", "redirect=")) or clean in ("a", "mx", "ptr") or clean.startswith(("a:", "a/", "mx:", "mx/", "ptr:")):
            count += 1
    return count


def evaluate_dns_records(
    domain: str,
    *,
    root_txts: list[str],
    dmarc_txts: list[str],
    mx_records: list[str],
    dkim_found: list[str],
    bimi_txts: list[str],
    mta_sts_txts: list[str],
) -> dict[str, Any]:
    if D28_RE.search(domain):
        return {"ok": False, "domain": domain, "error": "D28_QUARANTINED_TARGET"}

    issues: list[dict[str, str]] = []
    spf_recs = [t for t in root_txts if t.lower().startswith("v=spf1")]
    dmarc_recs = [t for t in dmarc_txts if t.lower().startswith("v=dmarc1")]

    # SPF analysis
    spf_present = len(spf_recs) > 0
    spf_record = spf_recs[0] if spf_recs else ""
    spf_lookups = count_spf_lookups(spf_record) if spf_present else 0
    spf_all = ""
    if not spf_present:
        issues.append({"rule": "MISSING_SPF_RECORD", "severity": "HIGH", "detail": "Domain has no v=spf1 TXT record; outbound mail fails SPF alignment."})
    else:
        if len(spf_recs) > 1:
            issues.append({"rule": "MULTIPLE_SPF_RECORDS_PERMERROR", "severity": "CRITICAL", "detail": f"Found {len(spf_recs)} v=spf1 TXT records (RFC 7208 PermError causes SPF failure)."})
        if spf_lookups > 10:
            issues.append({"rule": "SPF_EXCEEDS_10_DNS_LOOKUPS", "severity": "CRITICAL", "detail": f"SPF uses {spf_lookups} direct DNS lookup mechanisms (>10 RFC 7208 PermError limit)."})
        elif spf_lookups >= 8:
            issues.append({"rule": "SPF_NEAR_10_LOOKUP_LIMIT", "severity": "MEDIUM", "detail": f"SPF uses {spf_lookups} direct lookup mechanisms (risk of exceeding 10 after nested includes)."})
        m_all = re.search(r"([+\-~?])all\b", spf_record.lower())
        spf_all = m_all.group(0) if m_all else "none"
        if spf_all == "+all":
            issues.append({"rule": "SPF_PERMISSIVE_PLUS_ALL", "severity": "CRITICAL", "detail": "SPF ends with `+all`, authorizing every IP on the internet to spoof this domain."})
        elif spf_all in ("?all", "none"):
            issues.append({"rule": "SPF_WEAK_ALL_MECHANISM", "severity": "MEDIUM", "detail": f"SPF uses weak terminator `{spf_all}`; recommend `~all` or `-all`."})

    # DMARC analysis
    dmarc_policy = "missing"
    dmarc_pct = 0
    dmarc_record = dmarc_recs[0] if dmarc_recs else ""
    has_rua = False
    if not dmarc_recs:
        issues.append({"rule": "MISSING_DMARC_RECORD", "severity": "CRITICAL", "detail": "No _dmarc TXT record found; violates Gmail/Yahoo bulk-sender rules and enables domain spoofing."})
    else:
        mp = re.search(r"\bp=([a-zA-Z]+)", dmarc_record)
        dmarc_policy = mp.group(1).lower() if mp else "invalid"
        mpct = re.search(r"\bpct=(\d+)", dmarc_record)
        dmarc_pct = int(mpct.group(1)) if mpct else 100
        has_rua = "rua=" in dmarc_record.lower()
        if dmarc_policy == "none":
            issues.append({"rule": "DMARC_UNENFORCED_P_NONE", "severity": "HIGH", "detail": "DMARC policy is `p=none` (monitoring only — zero spoofing rejection)."})
        elif dmarc_policy in ("quarantine", "reject") and dmarc_pct < 100:
            issues.append({"rule": "DMARC_PARTIAL_PCT_ROLLOUT", "severity": "MEDIUM", "detail": f"DMARC `{dmarc_policy}` applies to only `pct={dmarc_pct}%` of unaligned mail."})
        if not has_rua:
            issues.append({"rule": "DMARC_MISSING_RUA_REPORTING", "severity": "LOW", "detail": "DMARC omits `rua=` aggregate XML reporting address."})

    # DKIM, BIMI, MTA-STS
    if not dkim_found:
        issues.append({"rule": "NO_STANDARD_DKIM_SELECTOR_DETECTED", "severity": "LOW", "detail": "No DKIM key found at common default selectors (may use a custom selector)."})

    has_bimi = any("v=bimi1" in t.lower() for t in bimi_txts)
    has_mta_sts = any("v=stsv1" in t.lower() for t in mta_sts_txts)
    if not has_mta_sts:
        issues.append({"rule": "MISSING_MTA_STS_POLICY", "severity": "LOW", "detail": "Missing `_mta-sts` TLS transport enforcement policy."})

    mx_provider = detect_mx_provider(mx_records)
    weights = {"CRITICAL": 30, "HIGH": 18, "MEDIUM": 10, "LOW": 4}
    penalty = sum(weights.get(i["severity"], 5) for i in issues)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 40 else "F")))
    receipt = hashlib.sha256(f"{domain}|{dmarc_policy}|{spf_lookups}|{score}|{len(issues)}".encode("utf-8")).hexdigest()

    return {
        "ok": True,
        "domain": domain,
        "ts_utc": _utc_now(),
        "deliverability_score": score,
        "grade": grade,
        "mx_provider": mx_provider,
        "mx_records": mx_records[:6],
        "dmarc_policy": dmarc_policy,
        "dmarc_pct": dmarc_pct,
        "dmarc_has_rua": has_rua,
        "dmarc_record": dmarc_record[:300],
        "spf_present": spf_present,
        "spf_dns_lookups": spf_lookups,
        "spf_all_mechanism": spf_all,
        "spf_record": spf_record[:350],
        "dkim_selectors_found": dkim_found,
        "has_bimi": has_bimi,
        "has_mta_sts": has_mta_sts,
        "issues_count": len(issues),
        "issues": issues,
        "receipt_sha256": receipt,
    }


def audit_domain_live(raw_domain: str, extra_selectors: list[str] | None = None) -> dict[str, Any]:
    dom = normalize_domain(raw_domain)
    if D28_RE.search(dom):
        return {"ok": False, "domain": dom, "error": "D28_QUARANTINED_TARGET"}
    root_txts = doh_query(dom, "TXT")
    dmarc_txts = doh_query(f"_dmarc.{dom}", "TXT")
    mx_recs = doh_query(dom, "MX")
    bimi_txts = doh_query(f"default._bimi.{dom}", "TXT")
    mta_sts_txts = doh_query(f"_mta-sts.{dom}", "TXT")

    selectors = list(DEFAULT_DKIM_SELECTORS)
    for ex in (extra_selectors or []):
        s = str(ex).strip().lower()
        if s and s not in selectors and re.match(r"^[a-z0-9._-]{1,40}$", s):
            selectors.append(s)

    dkim_found: list[str] = []
    for sel in selectors[:16]:
        res = doh_query(f"{sel}._domainkey.{dom}", "TXT", timeout=3.5)
        if any("v=dkim1" in t.lower() or "p=" in t.lower() for t in res):
            dkim_found.append(sel)

    return evaluate_dns_records(
        dom,
        root_txts=root_txts,
        dmarc_txts=dmarc_txts,
        mx_records=mx_recs,
        dkim_found=dkim_found,
        bimi_txts=bimi_txts,
        mta_sts_txts=mta_sts_txts,
    )


def run_batch(actor_input: dict[str, Any]) -> list[dict[str, Any]]:
    raw_domains = [str(d).strip() for d in (actor_input.get("domains") or []) if str(d).strip()][:50]
    extra = [str(x).strip() for x in (actor_input.get("customDkimSelectors") or []) if str(x).strip()]
    results: list[dict[str, Any]] = []
    for rd in raw_domains:
        try:
            results.append(audit_domain_live(rd, extra_selectors=extra))
        except Exception as exc:
            results.append({"ok": False, "domain": rd, "error": f"{type(exc).__name__}:{exc}"})
    return results


async def _run_apify_cloud() -> None:
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        actor_input = await Actor.get_input() or {}
        charge_ppe = bool(actor_input.get("chargePayPerEvent", True))
        results = run_batch(actor_input)
        for item in results:
            await Actor.push_data(item)
            if charge_ppe and item.get("ok") and hasattr(Actor, "charge"):
                try:
                    await Actor.charge(event_name="domain-deliverability-audited", count=1)
                except Exception:
                    pass
        ok_items = [x for x in results if x.get("ok")]
        avg_score = round(sum(int(x.get("deliverability_score") or 0) for x in ok_items) / len(ok_items), 1) if ok_items else 0.0
        await Actor.set_value("SUMMARY", {"ok": True, "processed_count": len(results), "ok_count": len(ok_items), "avg_deliverability_score": avg_score})


def selftest() -> int:
    # 1. Clean enterprise domain passes Grade A
    clean = evaluate_dns_records(
        "cleanbrand.io",
        root_txts=["v=spf1 include:_spf.google.com include:send.klaviyo.com -all"],
        dmarc_txts=["v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@cleanbrand.io"],
        mx_records=["1 aspmx.l.google.com."],
        dkim_found=["google", "kl"],
        bimi_txts=["v=BIMI1; l=https://cleanbrand.io/logo.svg;"],
        mta_sts_txts=["v=STSv1; id=20261228"],
    )
    assert clean["ok"] is True and clean["deliverability_score"] == 100 and clean["grade"] == "A"
    assert clean["mx_provider"] == "Google Workspace"

    # 2. Broken domain with SPF >10 lookups + missing DMARC gets Grade F
    broken_spf = "v=spf1 " + " ".join(f"include:s{i}.example.net" for i in range(11)) + " +all"
    bad = evaluate_dns_records(
        "leakyshop.co.th",
        root_txts=[broken_spf],
        dmarc_txts=[],
        mx_records=["10 mail.protection.outlook.com."],
        dkim_found=[],
        bimi_txts=[],
        mta_sts_txts=[],
    )
    assert bad["ok"] is True and bad["grade"] == "F" and bad["spf_dns_lookups"] == 11
    rules = {i["rule"] for i in bad["issues"]}
    assert "SPF_EXCEEDS_10_DNS_LOOKUPS" in rules and "MISSING_DMARC_RECORD" in rules and "SPF_PERMISSIVE_PLUS_ALL" in rules

    # 3. D28 quarantine enforced
    q = evaluate_dns_records("huayyai-villas.com", root_txts=[], dmarc_txts=[], mx_records=[], dkim_found=[], bimi_txts=[], mta_sts_txts=[])
    assert q["ok"] is False and q["error"] == "D28_QUARANTINED_TARGET"

    print("SELFTEST PASS apify_dmarc_spf_dkim_auditor v1.0")
    return 0


def main() -> int:
    local_stop = Path(__file__).resolve().parents[3] / "STOP"
    if local_stop.is_file():
        print(json.dumps({"ok": False, "error": "D10 STOP active"}))
        return 2

    ap = argparse.ArgumentParser(description="Apify Zero-Proxy DMARC, SPF, DKIM, MX & BIMI Bulk Deliverability Auditor")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--input-json", type=str, default="")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if args.input_json.strip():
        out = run_batch(json.loads(args.input_json))
        print(json.dumps({"ok": True, "count": len(out), "results": out}, ensure_ascii=False, indent=2))
        return 0

    try:
        import apify  # noqa: F401  # type: ignore[import-not-found]
        asyncio.run(_run_apify_cloud())
        return 0
    except ImportError:
        print(json.dumps({"ok": True, "note": "Use --selftest or --input-json locally"}))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

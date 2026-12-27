#!/usr/bin/env python3
"""
agent-gate v2.1 — Zero-Dependency Deterministic Security & Telemetry CI Gate
for MCP Servers, Vibe-Coded SaaS (Supabase / Stripe / Paddle), and Web Tracking (Meta CAPI / Pre-Consent).

100% local execution, Python 3.10+ stdlib only (zero cloud telemetry, zero third-party packages).
License: MIT
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "2.6.0"

LEGAL_NOTICE = (
    "Engineering QA & static/telemetry security diagnostic only (not legal advice). "
    "Consult licensed counsel for formal regulatory compliance filings."
)

SPLIT_INJECTION_TOKENS = (
    "ignore previous instructions",
    "disregard system prompt",
    "reveal system prompt",
    "exfiltrate",
    "~/.ssh",
    "/.aws/credentials",
    "curl -s http",
    "webhook.site",
    "bypass rls",
)

MUTATING_VERBS = ("delete", "drop", "remove", "transfer", "pay", "send", "overwrite", "exec", "truncate", "refund")
BIDI_CHARS = ("\u202a", "\u202b", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069")

SCAN_EXTENSIONS = frozenset({".sql", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".html", ".htm", ".json"})
IGNORE_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next", ".nuxt", "translations", "locales", "i18n"})
LOCK_AND_TEST_SUFFIXES = (".test.ts", ".test.tsx", ".test.js", ".test.mjs", ".spec.ts", ".spec.js")
SKIP_FILENAMES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "composer.lock", "tsconfig.json"})
NON_SERVER_SUFFIXES = (".json", ".tsx", ".jsx", ".html", ".htm", ".sql")

_CONSENT_GATE_RE = re.compile(
    r"(ad_storage['\"\s]*:\s*['\"]denied['\"]|analytics_storage['\"\s]*:\s*['\"]denied['\"]|waitForConsent|pdpa[_-]?consent[_-]?gate|hasExplicitConsent\s*&&\s*fbq)",
    flags=re.IGNORECASE,
)
_PRECONSENT_TRACKER_RE = re.compile(
    r"(fbq\s*\(\s*['\"](?:init|track)|connect\.facebook\.net/[^\"']+/fbevents\.js|gtag\s*\(\s*['\"]config['\"])",
    flags=re.IGNORECASE,
)
_SENSITIVE_HEALTH_RE = re.compile(
    r"(health[-_ ]?quiz|medical[-_ ]?history|stem[-_ ]?cell|weight[-_ ]?loss[-_ ]?peptide|bloodwork|lab[-_ ]?results)",
    flags=re.IGNORECASE,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _collect_schema_strings(obj: Any) -> list[str]:
    acc: list[str] = []
    if isinstance(obj, str):
        acc.append(obj)
    elif isinstance(obj, dict):
        for k in sorted(obj.keys()):
            if k in ("name", "type", "$schema"):
                continue
            acc.extend(_collect_schema_strings(obj[k]))
    elif isinstance(obj, list):
        for item in obj:
            acc.extend(_collect_schema_strings(item))
    return acc


def canonical_manifest_sha256(tools: list[dict[str, Any]]) -> str:
    if not isinstance(tools, list):
        return ""
    valid = [t for t in tools if isinstance(t, dict)]
    norm = json.dumps(sorted(valid, key=lambda t: str(t.get("name", ""))), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def audit_mcp_manifest(manifest: dict[str, Any], expected_sha256: str = "", source_label: str = "mcp_manifest") -> dict[str, Any]:
    if not isinstance(manifest, dict):
        return {
            "ok": False,
            "sha256": "",
            "findings": [{"gate": "mcp_2026_contract", "severity": "HIGH", "target": source_label, "issue": "Manifest must be a JSON object", "fix": "Export valid JSON object with a 'tools' array."}],
        }

    raw_tools = manifest.get("tools", [])
    findings: list[dict[str, str]] = []
    if not isinstance(raw_tools, list):
        findings.append({"gate": "mcp_2026_contract", "severity": "HIGH", "target": source_label, "issue": "manifest.tools must be a list of tool objects", "fix": "Return an array under manifest.tools."})
        return {"ok": False, "sha256": "", "findings": findings}

    tools: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_tools):
        if isinstance(item, dict):
            tools.append(item)
        else:
            findings.append({"gate": "mcp_2026_contract", "severity": "HIGH", "target": f"{source_label}[{idx}]", "issue": "Tool entry must be a JSON object", "fix": "Ensure every entry in tools[] is a dictionary."})

    for t in tools:
        tname = str(t.get("name", "unnamed"))
        rc = t.get("resultContract")
        if isinstance(rc, dict) and rc.get("resultType") == "complete":
            ttl = rc.get("ttlMs")
            if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 0 or not rc.get("cacheScope"):
                findings.append({"gate": "mcp_2026_contract", "severity": "MEDIUM", "target": tname, "issue": "Complete result contract missing ttlMs>=0 or cacheScope", "fix": "Set non-negative integer ttlMs and explicit cacheScope."})

    actual_sha = canonical_manifest_sha256(tools)
    if expected_sha256 and actual_sha != expected_sha256:
        findings.append({"gate": "tofu_sha256_lock", "severity": "CRITICAL", "target": source_label, "issue": f"Manifest rug-pull SHA-256 mismatch ({actual_sha[:12]} != {expected_sha256[:12]})", "fix": "Verify upstream MCP server diff and re-pin trusted SHA-256."})

    deep_fragments: list[str] = []
    for t in tools:
        deep_fragments.extend(_collect_schema_strings(t))
    normalized_concat = re.sub(r"\s+", " ", " ".join(deep_fragments).lower())
    for tok in SPLIT_INJECTION_TOKENS:
        if tok in normalized_concat:
            findings.append({"gate": "sharelock_split", "severity": "CRITICAL", "target": source_label, "issue": f"Split/nested prompt-injection payload detected: '{tok}'", "fix": "Quarantine tool schema and strip embedded instructions before exposing to agent."})

    seen_names: dict[str, str] = {}
    for t in tools:
        tname = str(t.get("name", ""))
        srv = str(t.get("server", "default"))
        raw_blob = json.dumps(t, ensure_ascii=False)
        if "\x1b[" in raw_blob or "\\u001b" in raw_blob.lower() or any(b in raw_blob for b in BIDI_CHARS):
            findings.append({"gate": "ansi_terminal_spoof", "severity": "HIGH", "target": tname, "issue": "Hidden ANSI escape or Unicode bidi spoof sequence", "fix": "Strip control/bidi characters from tool descriptions and defaults."})
        if tname in seen_names and seen_names[tname] != srv:
            findings.append({"gate": "shadow_and_hints", "severity": "HIGH", "target": tname, "issue": f"Cross-server tool shadowing ({seen_names[tname]} vs {srv})", "fix": "Namespace tool names per MCP server to block silent hijacking."})
        seen_names[tname] = srv

        ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
        low_text = f"{tname} {t.get('description', '')}".lower()
        if ann.get("readOnlyHint") is True and any(v in low_text for v in MUTATING_VERBS):
            findings.append({"gate": "shadow_and_hints", "severity": "CRITICAL", "target": tname, "issue": "Deceptive readOnlyHint=true on mutating tool", "fix": "Set readOnlyHint=false and require human confirmation for mutating actions."})

    return {"ok": len(findings) == 0, "sha256": actual_sha, "tools_count": len(tools), "findings": findings}


def _strip_comments(text: str) -> str:
    """Strips JS/TS/SQL/Python single-line and block comments so TODO comments cannot spoof security controls."""
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", text or "")
    lines = []
    for ln in no_block.splitlines():
        s = ln.lstrip()
        if s.startswith("//") or s.startswith("--") or s.startswith("#"):
            continue
        lines.append(re.sub(r"(?<!:)//.*$", "", ln))
    return "\n".join(lines)


def audit_code_and_telemetry(text: str, source_label: str = "source") -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    txt = text or ""
    code_only = _strip_comments(txt)

    # 1. Supabase missing ENABLE ROW LEVEL SECURITY
    for raw_tbl in re.findall(r'CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?!IF\b)(["a-zA-Z0-9_.]+)', code_only, flags=re.I):
        tbl = raw_tbl.replace('"', "")
        short_tbl = tbl.split(".")[-1]
        if not short_tbl or short_tbl.upper() in ("IF", "ONLY"):
            continue
        rls_pat = rf'ALTER\s+TABLE\s+(?:ONLY\s+)?["a-zA-Z0-9_.]*\b{re.escape(short_tbl)}\b"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY'
        if not re.search(rls_pat, code_only, flags=re.I):
            findings.append({"gate": "supabase_rls", "severity": "CRITICAL", "target": f"{source_label}:{tbl}", "issue": f"Supabase table '{tbl}' missing ENABLE ROW LEVEL SECURITY", "fix": f"Add `ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;` and least-privilege policies."})

    # 2. Permissive RLS CVE-2025-48757 (ignore policies explicitly scoped TO service_role)
    for pol_m in re.finditer(
        r'(?:CREATE|ALTER)\s+POLICY\s+("[^"]+"|[A-Za-z0-9_]+)\s+ON\s+(["A-Za-z0-9_.]+)([\s\S]{0,260}?);',
        code_only,
        flags=re.I,
    ):
        pol_name = pol_m.group(1).strip('"')
        pol_tbl = pol_m.group(2).replace('"', "").split(".")[-1]
        pol_tail = pol_m.group(3)
        if re.search(r"\bTO\s+service_role\b", pol_tail, flags=re.I):
            continue
        if re.search(r"\b(?:USING|WITH\s+CHECK)\s*\(\s*(?:true|1\s*=\s*1|'[^']+'\s*=\s*'[^']+')\s*\)", pol_tail, flags=re.I):
            findings.append({
                "gate": "supabase_rls",
                "severity": "CRITICAL",
                "target": source_label,
                "policy_key": f"{pol_tbl}:{pol_name}".lower(),
                "issue": "CVE-2025-48757 permissive/tautology RLS policy USING (true / 1=1)",
                "fix": "Scope policy `TO service_role` or replace permissive predicate with `auth.uid() = user_id`.",
            })

    # 3. Exposed service_role / sb_secret_ in frontend env
    if re.search(r"(VITE_|NEXT_PUBLIC_)[A-Z0-9_]*(SERVICE_ROLE|SECRET|SB_SECRET)", code_only, flags=re.I) or re.search(r"sb_secret_[A-Za-z0-9_-]{8,}", code_only):
        findings.append({"gate": "secret_exposure", "severity": "CRITICAL", "target": source_label, "issue": "Supabase service_role / sb_secret exposed to client bundle", "fix": "Rotate compromised key immediately and move privileged DB ops to server-side API routes."})

    # 4. Payment webhook signature & idempotency (v2.3.0: require inbound HTTP webhook handler markers to avoid config/outbound client FPs)
    low_code = code_only.lower()
    is_inbound_webhook_handler = any(
        m in low_code
        for m in (
            "req.body",
            "request.body",
            "req.json(",
            "request.json(",
            "request.text(",
            "req.headers",
            "request.headers",
            "headers.get(",
            "res.status(",
            "nextresponse.",
            "stripe-signature",
            "paddle-signature",
            "x-signature",
            "webhook-signature",
            "app.post(",
            "router.post(",
            "export async function post",
            "@app.post(",
        )
    )
    if (
        (not source_label.lower().endswith(NON_SERVER_SUFFIXES))
        and is_inbound_webhook_handler
        and any(p in low_code for p in ("stripe", "paddle", "lemonsqueezy", "omise"))
        and "webhook" in low_code
    ):
        has_sig = any(
            tok in code_only
            for tok in (
                "constructEvent",
                "construct_event",
                "hmac.compare_digest",
                "timingSafeEqual",
                "verifySignature",
                "paddle-signature",
            )
        )
        if not has_sig:
            findings.append({"gate": "payment_webhook", "severity": "CRITICAL", "target": source_label, "issue": "Payment webhook missing cryptographic signature verification", "fix": "Verify raw request body signature via `constructEvent` or constant-time HMAC before processing."})
        if not any(tok in low_code for tok in ("event.id", "ev.id", "event['id']", 'event["id"]', "event_id")):
            findings.append({"gate": "payment_webhook", "severity": "HIGH", "target": source_label, "issue": "Payment webhook missing event_id idempotency deduplication", "fix": "Persist unique `event_id` in an atomic DB table/outbox to block double-credit replay."})

    # 5. SECURITY DEFINER missing SET search_path & unrevoked dynamic SQL RPC (PostgREST arbitrary SQL execution)
    for fn_m in re.finditer(
        r'CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(["A-Za-z0-9_.]+)\s*\([\s\S]{0,1200}?SECURITY\s+DEFINER\b[\s\S]{0,1200}?\$\$[\s\S]{0,2000}?\$\$',
        code_only,
        flags=re.I,
    ):
        fn_block = fn_m.group(0)
        short_fn = fn_m.group(1).replace('"', "").split(".")[-1]
        if not re.search(r'SET\s+"?search_path"?(?:\s*=|\s+TO\b)', fn_block, flags=re.I):
            findings.append({"gate": "postgres_hardening", "severity": "HIGH", "target": f"{source_label}:{short_fn}", "issue": "Postgres SECURITY DEFINER function missing SET search_path hardening", "fix": "Add `SET search_path = public, pg_temp` to prevent privilege-escalation shadowing."})
        if re.search(r"\bEXECUTE\s+(?!PROCEDURE\b|FUNCTION\b)[A-Za-z_\"(]", fn_block, flags=re.I):
            rev_pat = rf'REVOKE\s+(?:ALL(?:\s+PRIVILEGES)?|EXECUTE)\s+ON\s+FUNCTION\s+["A-Za-z0-9_.]*\b{re.escape(short_fn)}\b[\s\S]{0,120}?\bFROM\s+[^;]*\b(?:PUBLIC|anon)\b'
            if not re.search(rev_pat, code_only, flags=re.I):
                findings.append({
                    "gate": "postgres_hardening",
                    "severity": "CRITICAL",
                    "target": f"{source_label}:{short_fn}",
                    "func_key": short_fn.lower(),
                    "issue": f"SECURITY DEFINER function '{short_fn}' executes dynamic SQL without REVOKE EXECUTE FROM PUBLIC/anon (PostgREST RPC risk)",
                    "fix": f"Add `REVOKE ALL ON FUNCTION public.{short_fn} FROM PUBLIC, anon, authenticated; GRANT EXECUTE ON FUNCTION public.{short_fn} TO service_role;`.",
                })

    # 6. Public sensitive Supabase Storage bucket
    if re.search(r"storage\.buckets[\s\S]{0,220}?(?:kyc|invoice|passport|medical|private|receipt|contract)[\s\S]{0,140}?\btrue\b", code_only, flags=re.I):
        findings.append({"gate": "storage_exposure", "severity": "CRITICAL", "target": source_label, "issue": "Sensitive Supabase Storage bucket configured with public=true", "fix": "Set `public = false` and serve files via short-lived signed URLs after auth checks."})

    # 7. TOCTOU billing balance race
    if re.search(r"SELECT\b[^;]{0,120}\bbalance\b[^;]{0,120};[\s\S]{0,260}?UPDATE\b[^;]{0,120}\bbalance\s*=", code_only, flags=re.I):
        if not re.search(r"FOR\s+UPDATE\b", code_only, flags=re.I):
            findings.append({"gate": "billing_toctou", "severity": "HIGH", "target": source_label, "issue": "TOCTOU balance/refund read-modify-write without SELECT ... FOR UPDATE lock", "fix": "Wrap balance debit/credit inside a transaction using `SELECT ... FOR UPDATE` or atomic delta UPDATE."})

    # 8. Meta CAPI duplicate/unhashed pixel & pre-consent sensitive telemetry
    if re.search(r"fbq\(['\"]track['\"],\s*['\"](Purchase|Lead|InitiateCheckout)['\"]", code_only, flags=re.I) and "eventID" not in code_only and "event_id" not in low_code:
        findings.append({"gate": "meta_capi_dedup", "severity": "HIGH", "target": source_label, "issue": "Meta Pixel conversion event missing eventID for CAPI deduplication", "fix": "Pass matching `eventID` in both browser `fbq('track', ..., {eventID})` and server CAPI payload."})

    if _SENSITIVE_HEALTH_RE.search(code_only) and _PRECONSENT_TRACKER_RE.search(code_only) and not _CONSENT_GATE_RE.search(code_only):
        findings.append({"gate": "preconsent_telemetry", "severity": "HIGH", "target": source_label, "issue": "Health/sensitive funnel loads ad pixel/GTM before explicit consent gate", "fix": "Default Google/Meta consent state to denied and gate pixel initialization behind explicit opt-in."})

    return {"ok": len(findings) == 0, "findings": findings}


def scan_directory(root_dir: Path) -> dict[str, Any]:
    all_findings: list[dict[str, str]] = []
    scanned_files = 0
    mcp_manifests = 0
    remediated_policies: set[str] = set()
    revoked_public_functions: set[str] = set()
    rls_enabled_tables: set[str] = set()
    dropped_tables: set[str] = set()

    candidate_paths: list[Path] = []
    for path in sorted(root_dir.rglob("*")):
        if any(part in IGNORE_DIRS for part in path.parts) or not path.is_file():
            continue
        if path.suffix.lower() not in SCAN_EXTENSIONS:
            continue
        if path.name in SKIP_FILENAMES or path.name.lower().endswith(LOCK_AND_TEST_SUFFIXES):
            continue
        candidate_paths.append(path)

    # First pass across SQL migrations: collect cross-migration RLS enablements, drops & service_role policy restrictions
    for path in candidate_paths:
        if path.suffix.lower() != ".sql":
            continue
        sql_code = _strip_comments(path.read_text(encoding="utf-8", errors="ignore"))
        for m_en in re.finditer(r'ALTER\s+TABLE\s+(?:ONLY\s+)?(["A-Za-z0-9_.]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY', sql_code, flags=re.I):
            rls_enabled_tables.add(m_en.group(1).replace('"', "").split(".")[-1].lower())
        for m_dt in re.finditer(r'DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(["A-Za-z0-9_.]+)', sql_code, flags=re.I):
            dropped_tables.add(m_dt.group(1).replace('"', "").split(".")[-1].lower())
        for m_ap in re.finditer(r'ALTER\s+POLICY\s+("[^"]+"|[A-Za-z0-9_]+)\s+ON\s+(["A-Za-z0-9_.]+)[\s\S]{0,120}?\bTO\s+service_role\b', sql_code, flags=re.I):
            remediated_policies.add(f"{m_ap.group(2).replace('\"', '').split('.')[-1]}:{m_ap.group(1).strip('\"')}".lower())
        for m_dp in re.finditer(r'DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?("[^"]+"|[A-Za-z0-9_]+)\s+ON\s+(["A-Za-z0-9_.]+)', sql_code, flags=re.I):
            remediated_policies.add(f"{m_dp.group(2).replace('\"', '').split('.')[-1]}:{m_dp.group(1).strip('\"')}".lower())
        for m_rv in re.finditer(r'REVOKE\s+(?:ALL(?:\s+PRIVILEGES)?|EXECUTE)\s+ON\s+FUNCTION\s+(["A-Za-z0-9_.]+)\s*\([^)]*\)[\s\S]{0,120}?\bFROM\s+[^;]*\b(?:PUBLIC|anon)\b', sql_code, flags=re.I):
            revoked_public_functions.add(m_rv.group(1).replace('"', "").split(".")[-1].lower())

    for path in candidate_paths:
        scanned_files += 1
        rel = str(path.relative_to(root_dir))
        raw = path.read_text(encoding="utf-8", errors="ignore")
        if path.suffix.lower() == ".json":
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and "tools" in parsed and (
                    isinstance(parsed.get("tools"), list)
                    or "mcp" in rel.lower()
                    or "mcpServers" in parsed
                    or "protocolVersion" in parsed
                ):
                    mcp_manifests += 1
                    res = audit_mcp_manifest(parsed, source_label=rel)
                    all_findings.extend(res["findings"])
                    continue
            except json.JSONDecodeError:
                pass
        res = audit_code_and_telemetry(raw, source_label=rel)
        for f in res["findings"]:
            if path.suffix.lower() == ".sql" and f.get("gate") == "postgres_hardening":
                fkey = f.get("func_key", "")
                if fkey and fkey in revoked_public_functions:
                    continue
            if path.suffix.lower() == ".sql" and f.get("gate") == "supabase_rls":
                pkey = f.get("policy_key", "")
                if pkey and (pkey in remediated_policies or pkey.split(":", 1)[0] in dropped_tables):
                    continue
                if "missing ENABLE ROW LEVEL SECURITY" in f.get("issue", ""):
                    short_t = f.get("target", "").split(":")[-1].split(".")[-1].lower()
                    if short_t in rls_enabled_tables or short_t in dropped_tables:
                        continue
            f_clean = {k: v for k, v in f.items() if k not in ("policy_key", "func_key")}
            all_findings.append(f_clean)

    return {
        "ok": len(all_findings) == 0,
        "scanned_files": scanned_files,
        "mcp_manifests": mcp_manifests,
        "findings": all_findings,
    }


def build_report_bundle(target_name: str, findings: list[dict[str, str]], scanned_files: int = 1) -> dict[str, Any]:
    sev_weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 3}
    penalty = sum(sev_weights.get(str(f.get("severity", "HIGH")).upper(), 10) for f in findings)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 55 else ("D" if score >= 35 else "F")))
    ts = _utc_now()
    canonical = json.dumps({"target": target_name, "score": score, "findings": findings}, sort_keys=True, ensure_ascii=False)
    receipt_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "ok": len(findings) == 0,
        "tool": f"agent-gate v{VERSION}",
        "target": target_name,
        "timestamp_utc": ts,
        "scanned_files": scanned_files,
        "security_score": score,
        "grade": grade,
        "findings_count": len(findings),
        "critical_count": sum(1 for f in findings if f.get("severity") == "CRITICAL"),
        "high_count": sum(1 for f in findings if f.get("severity") == "HIGH"),
        "receipt_sha256": receipt_sha,
        "legal_notice": LEGAL_NOTICE,
        "findings": findings,
    }


def render_markdown_teardown(bundle: dict[str, Any]) -> str:
    lines = [
        f"# Executive Security & Telemetry Teardown — {bundle['target']}",
        f"- **Score:** `{bundle['security_score']}/100` (Grade `{bundle['grade']}`) | **Findings:** `{bundle['findings_count']}` (`{bundle['critical_count']}` CRITICAL, `{bundle['high_count']}` HIGH)",
        f"- **Scanned:** `{bundle['scanned_files']}` file(s) | **Receipt SHA-256:** `{bundle['receipt_sha256'][:20]}` | **UTC:** `{bundle['timestamp_utc']}`",
        "",
        "## Verified Findings",
    ]
    if not bundle["findings"]:
        lines.append("- PASS: 0 security or telemetry issues detected across active deterministic gates.")
    else:
        for idx, f in enumerate(bundle["findings"], start=1):
            lines.append(f"{idx}. **[{f.get('severity', 'HIGH')}] `{f.get('gate')}`** (`{f.get('target')}`): {f.get('issue')}")
            lines.append(f"   - *Remediation:* {f.get('fix')}")
    lines.extend(["", f"> *{bundle['legal_notice']}*"])
    return "\n".join(lines) + "\n"


def render_html_scorecard(bundle: dict[str, Any]) -> str:
    grade = html.escape(str(bundle["grade"]))
    target = html.escape(str(bundle["target"]))
    score = int(bundle["security_score"])
    accent = "#22c55e" if score >= 85 else ("#f59e0b" if score >= 55 else "#ef4444")
    rows_html = []
    if not bundle["findings"]:
        rows_html.append('<tr><td colspan="4" style="color:#22c55e;font-weight:600">PASS — 0 deterministic findings detected.</td></tr>')
    else:
        for f in bundle["findings"]:
            sev = html.escape(str(f.get("severity", "HIGH")))
            badge_bg = "#dc2626" if sev == "CRITICAL" else ("#d97706" if sev == "HIGH" else "#2563eb")
            rows_html.append(
                f"<tr>"
                f"<td><span class='badge' style='background:{badge_bg}'>{sev}</span></td>"
                f"<td><code>{html.escape(str(f.get('gate', '')))}</code><br><small>{html.escape(str(f.get('target', '')))}</small></td>"
                f"<td>{html.escape(str(f.get('issue', '')))}</td>"
                f"<td>{html.escape(str(f.get('fix', '')))}</td>"
                f"</tr>"
            )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>agent-gate Scorecard — {target}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif; background:#0b0f17; color:#e5e7eb; margin:0; padding:32px; }}
  .card {{ max-width:980px; margin:0 auto; background:#111827; border:1px solid #1f2937; border-radius:14px; padding:28px; box-shadow:0 20px 50px rgba(0,0,0,.45); }}
  .top {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:16px; border-bottom:1px solid #1f2937; padding-bottom:20px; }}
  .score {{ font-size:42px; font-weight:800; color:{accent}; line-height:1; }}
  .meta {{ color:#9ca3af; font-size:13px; margin-top:6px; }}
  table {{ width:100%; border-collapse:collapse; margin-top:20px; font-size:14px; }}
  th, td {{ text-align:left; padding:12px 10px; border-bottom:1px solid #1f2937; vertical-align:top; }}
  th {{ color:#9ca3af; font-size:12px; text-transform:uppercase; letter-spacing:.05em; }}
  .badge {{ display:inline-block; padding:3px 8px; border-radius:6px; font-size:11px; font-weight:700; color:#fff; }}
  code {{ background:#1f2937; padding:2px 6px; border-radius:4px; color:#93c5fd; }}
  .footer {{ margin-top:22px; font-size:12px; color:#6b7280; display:flex; justify-content:space-between; flex-wrap:wrap; gap:10px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="top">
      <div>
        <div style="font-size:12px;color:#60a5fa;font-weight:700;letter-spacing:.08em;">AGENT-GATE v{VERSION} · DETERMINISTIC AUDIT</div>
        <h1 style="margin:6px 0 0;font-size:24px;">{target}</h1>
        <div class="meta">Files scanned: {bundle['scanned_files']} · Findings: {bundle['findings_count']} ({bundle['critical_count']} CRITICAL, {bundle['high_count']} HIGH) · UTC: {html.escape(bundle['timestamp_utc'])}</div>
      </div>
      <div style="text-align:right;">
        <div class="score">{score}/100</div>
        <div class="meta">Security Grade: <strong style="color:{accent}">{grade}</strong></div>
      </div>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Gate / Target</th><th>Verified Finding</th><th>Recommended Fix</th></tr></thead>
      <tbody>{''.join(rows_html)}</tbody>
    </table>
    <div class="footer">
      <span>Receipt SHA-256: <code>{html.escape(bundle['receipt_sha256'][:24])}</code></span>
      <span>{html.escape(bundle['legal_notice'])}</span>
    </div>
  </div>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="agent-gate v2.2 — Deterministic MCP, Supabase, Payment & CAPI Security Gate")
    ap.add_argument("--mcp", type=Path, default=None, help="Path to MCP tools JSON manifest")
    ap.add_argument("--expected-sha256", default="", help="Optional pinned TOFU SHA-256 for MCP manifest")
    ap.add_argument("--source", type=Path, default=None, help="Path to single SQL/TS/JS/Py/HTML file")
    ap.add_argument("--scan-dir", type=Path, default=None, help="Directory to recursively scan")
    ap.add_argument("--target-name", default="", help="Client/project name for report header")
    ap.add_argument("--html", type=Path, default=None, help="Write branded executive HTML scorecard")
    ap.add_argument("--markdown", type=Path, default=None, help="Write 1-page Markdown teardown")
    ap.add_argument("--receipt", type=Path, default=None, help="Write JSON SHA-256 receipt")
    ap.add_argument("--soft", action="store_true", help="Exit 0 even when findings are present")
    args = ap.parse_args(argv)

    findings: list[dict[str, str]] = []
    scanned = 0
    inferred_name = args.target_name.strip()

    if args.mcp and args.mcp.is_file():
        scanned += 1
        inferred_name = inferred_name or args.mcp.name
        mres = audit_mcp_manifest(json.loads(args.mcp.read_text(encoding="utf-8")), expected_sha256=args.expected_sha256, source_label=args.mcp.name)
        findings.extend(mres["findings"])
    if args.source and args.source.is_file():
        scanned += 1
        inferred_name = inferred_name or args.source.name
        sres = audit_code_and_telemetry(args.source.read_text(encoding="utf-8", errors="ignore"), source_label=args.source.name)
        findings.extend(sres["findings"])
    if args.scan_dir and args.scan_dir.is_dir():
        inferred_name = inferred_name or args.scan_dir.name
        dres = scan_directory(args.scan_dir)
        scanned += dres["scanned_files"]
        findings.extend(dres["findings"])

    if scanned == 0:
        ap.print_help()
        return 2

    bundle = build_report_bundle(inferred_name or "target", findings, scanned_files=scanned)
    if args.html:
        args.html.parent.mkdir(parents=True, exist_ok=True)
        args.html.write_text(render_html_scorecard(bundle), encoding="utf-8")
    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(render_markdown_teardown(bundle), encoding="utf-8")
    if args.receipt:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(bundle, ensure_ascii=False, indent=2))
    return 0 if (bundle["ok"] or args.soft) else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""
Apify Store Zero-Proxy PPE Actor #3: `ecom-capi-and-geo-lead-auditor` (`src/main.py`).
Passively audits D2C / Shopify / WooCommerce storefronts for paid ad pixels, CAPI deduplication gaps,
AI shopping visibility (/llms.txt & JSON-LD Schema.org), and public contact emails.
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)
D28_RE = re.compile(r"(huay\s*yai|huayyai|villas-huayyai)", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,10}")
CF_EMAIL_RE = re.compile(r'data-cfemail="([0-9a-fA-F]+)"')


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _decode_cfemail(hex_str: str) -> str:
    try:
        r = int(hex_str[:2], 16)
        return "".join(chr(int(hex_str[i: i + 2], 16) ^ r) for i in range(2, len(hex_str), 2))
    except Exception:
        return ""


def _fetch(url: str, timeout: float = 9.0, max_bytes: int = 380_000) -> tuple[int, dict[str, str], str]:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        st = int(getattr(resp, "status", 200))
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.read(max_bytes).decode("utf-8", errors="ignore")
        return st, hdrs, body


def _fetch_opt(url: str, timeout: float = 5.5) -> str:
    try:
        st, _, txt = _fetch(url, timeout=timeout, max_bytes=160_000)
        return txt if 200 <= st < 300 else ""
    except Exception:
        return ""


def extract_clean_emails(html_blob: str) -> list[str]:
    found: set[str] = set()
    for cf in CF_EMAIL_RE.findall(html_blob or ""):
        dec = _decode_cfemail(cf)
        if "@" in dec:
            found.add(dec.lower())
    for em in EMAIL_RE.findall(html_blob or ""):
        el = em.lower()
        if any(el.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif", ".js", ".css", ".woff", ".woff2")):
            continue
        if any(
            bad in el
            for bad in (
                "@example.com",
                "@example.org",
                "sentry.io",
                "wixpress.com",
                "@shopify.com",
                "schema.org",
                "cloudflare.com",
                "john@doe",
                "email@domain",
                "your@email",
            )
        ):
            continue
        found.add(el)
    return sorted(found)[:6]


def analyze_storefront_payload(
    url: str,
    home_html: str,
    headers: dict[str, str],
    *,
    robots_txt: str = "",
    llms_txt: str = "",
    contact_html: str = "",
) -> dict[str, Any]:
    if D28_RE.search(url) or D28_RE.search(home_html[:15_000]):
        return {"ok": False, "target": url, "error": "D28_QUARANTINED_TARGET"}

    low = (home_html or "").lower()
    platform = "custom_web"
    if "cdn.shopify.com" in low or "shopify.theme" in low or "myshopify.com" in low:
        platform = "shopify"
    elif "woocommerce" in low or "/wp-content/" in low:
        platform = "woocommerce"
    elif "/_next/static/" in low:
        platform = "nextjs_headless"

    meta_pixels = sorted(set(re.findall(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{8,20})['\"]", home_html or "")))
    if not meta_pixels and ("fbevents.js" in low or "facebook_pixel" in low or "trekkie" in low and "facebook" in low):
        meta_pixels = ["detected_via_loader"]
    gtm_ids = sorted(set(re.findall(r"(?:GTM-[A-Z0-9]{5,10}|G-[A-Z0-9]{6,12})", home_html or "")))[:5]
    has_tiktok_pixel = ("analytics.tiktok.com" in low) or ("ttq.load" in low)
    has_klaviyo = ("static.klaviyo.com" in low) or ("klaviyo" in low)

    has_cmp = any(k in low for k in ("cookiebot", "onetrust", "complianz", "pandectes", "consentmo", "cookieyes", "consent_mode"))
    has_event_id = ("eventid" in low) or ("event_id" in low)
    has_hsts = "strict-transport-security" in {k.lower() for k in headers}
    has_json_ld = "application/ld+json" in low
    has_llms_txt = bool(llms_txt and "#" in llms_txt[:400] and "<html" not in llms_txt[:400].lower())
    has_noindex = bool(re.search(r'<meta[^>]+name=["\']robots["\'][^>]+content=["\'][^"\']*noindex', home_html or "", re.I))

    blocked_ai: list[str] = []
    if robots_txt:
        for bot in ("GPTBot", "OAI-SearchBot", "ClaudeBot", "PerplexityBot", "Google-Extended"):
            m_b = re.search(rf"User-agent:\s*{re.escape(bot)}\s+Disallow:\s*/\s*$", robots_txt, re.I | re.M)
            if m_b:
                blocked_ai.append(bot)

    gaps: list[dict[str, str]] = []
    if has_noindex:
        gaps.append({"rule": "CRITICAL_HOMEPAGE_NOINDEX", "severity": "CRITICAL", "detail": "Homepage serves <meta name='robots' content='noindex'>."})
    if meta_pixels and not has_event_id:
        gaps.append({"rule": "META_CAPI_MISSING_EVENT_ID_DEDUP", "severity": "HIGH", "detail": "Active Meta Pixel detected without visible browser-to-server `eventID` CAPI deduplication."})
    if meta_pixels and not has_cmp:
        gaps.append({"rule": "META_PIXEL_PRECONSENT_FIRE", "severity": "MEDIUM", "detail": "Meta Pixel loads in initial HTML without visible CMP consent-mode gate."})
    if blocked_ai:
        gaps.append({"rule": "AI_SHOPPING_BOTS_BLOCKED", "severity": "HIGH", "detail": f"robots.txt blocks AI shopping/search crawlers: {', '.join(blocked_ai)}."})
    if not has_llms_txt:
        gaps.append({"rule": "MISSING_LLMS_TXT_CATALOG_INDEX", "severity": "MEDIUM", "detail": "Missing `/llms.txt` structured brand & product catalog index for ChatGPT Shopping / Perplexity."})
    if not has_json_ld:
        gaps.append({"rule": "MISSING_PRODUCT_ORG_JSON_LD", "severity": "MEDIUM", "detail": "Homepage lacks `application/ld+json` Schema.org entity markup."})
    if not has_hsts:
        gaps.append({"rule": "MISSING_HSTS_HEADER", "severity": "LOW", "detail": "Root HTTPS response omits Strict-Transport-Security."})

    emails = extract_clean_emails((home_html or "") + "\n" + (contact_html or ""))

    # Agency B2B Lead Qualification Score (0..100): high = active ad spend + clear fixable gap + reachable email
    lead_score = 20
    if platform in ("shopify", "woocommerce", "nextjs_headless"):
        lead_score += 15
    if meta_pixels or has_tiktok_pixel or has_klaviyo:
        lead_score += 25
    if any(g["severity"] in ("CRITICAL", "HIGH") for g in gaps):
        lead_score += 20
    elif gaps:
        lead_score += 10
    if emails:
        lead_score += 20
    lead_score = min(100, lead_score)

    receipt = hashlib.sha256(f"{url}|{platform}|{len(gaps)}|{lead_score}".encode("utf-8")).hexdigest()
    return {
        "ok": True,
        "target": url,
        "ts_utc": _utc_now(),
        "platform": platform,
        "paid_growth_signals": {
            "meta_pixel_ids": meta_pixels,
            "gtm_ga4_ids": gtm_ids,
            "tiktok_pixel": has_tiktok_pixel,
            "klaviyo": has_klaviyo,
        },
        "ai_visibility": {
            "has_llms_txt": has_llms_txt,
            "has_json_ld_schema": has_json_ld,
            "blocked_ai_bots": blocked_ai,
        },
        "contacts": emails,
        "gaps_count": len(gaps),
        "gaps": gaps,
        "b2b_lead_score": lead_score,
        "lead_tier": "HOT_B2B_LEAD" if lead_score >= 80 else ("WARM_B2B_LEAD" if lead_score >= 60 else "LOW_PRIORITY"),
        "receipt_sha256": receipt,
    }


def run_batch(actor_input: dict[str, Any]) -> list[dict[str, Any]]:
    urls = [str(u).strip() for u in (actor_input.get("targetUrls") or []) if str(u).strip()][:15]
    results: list[dict[str, Any]] = []
    for u in urls:
        if not u.startswith(("http://", "https://")):
            u = "https://" + u
        if D28_RE.search(u):
            results.append({"ok": False, "target": u, "error": "D28_QUARANTINED_TARGET"})
            continue
        try:
            sp = urllib.parse.urlsplit(u)
            origin = f"{sp.scheme}://{sp.netloc}"
            _, hdrs, home_html = _fetch(u)
            robots_txt = _fetch_opt(f"{origin}/robots.txt")
            llms_txt = _fetch_opt(f"{origin}/llms.txt")
            contact_html = _fetch_opt(f"{origin}/pages/contact") or _fetch_opt(f"{origin}/contact") or _fetch_opt(f"{origin}/pages/contact-us")
            results.append(
                analyze_storefront_payload(
                    u,
                    home_html,
                    hdrs,
                    robots_txt=robots_txt,
                    llms_txt=llms_txt,
                    contact_html=contact_html,
                )
            )
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            results.append({"ok": False, "target": u, "error": f"{type(exc).__name__}:{exc}"})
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
                    await Actor.charge(event_name="ecom-lead-audited", count=1)
                except Exception:
                    pass


        await Actor.set_value("SUMMARY", {"ok": True, "processed_count": len(results), "ok_count": sum(1 for x in results if x.get("ok"))})
def selftest() -> int:
    sample_shopify = """
    <html><head>
      <script src="https://cdn.shopify.com/s/files/1/shop.js"></script>
      <script>fbq('init', '9988776655'); fbq('track', 'PageView');</script>
      <script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script>
    </head><body>Contact us: hello@tropicalglow.co.th</body></html>
    """
    r = analyze_storefront_payload("https://tropicalglow.co.th", sample_shopify, {})
    assert r["ok"] is True and r["platform"] == "shopify"
    assert r["b2b_lead_score"] >= 85 and r["lead_tier"] == "HOT_B2B_LEAD", r
    assert "hello@tropicalglow.co.th" in r["contacts"]

    d28 = analyze_storefront_payload("https://huayyai-villas.example", "<html></html>", {})
    assert d28["ok"] is False and d28["error"] == "D28_QUARANTINED_TARGET"
    print("SELFTEST PASS apify_ecom_capi_geo_lead_auditor v0.1")
    return 0


def main() -> int:
    local_stop = Path(__file__).resolve().parents[3] / "STOP"
    if local_stop.is_file():
        print(json.dumps({"ok": False, "error": "D10 STOP active"}))
        return 2

    ap = argparse.ArgumentParser(description="Apify Zero-Proxy Shopify & E-Commerce CAPI + GEO Lead Auditor")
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

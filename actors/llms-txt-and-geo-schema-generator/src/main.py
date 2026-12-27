#!/usr/bin/env python3
"""
Apify Store Zero-Proxy Pay-Per-Event (PPE) Actor: `llms-txt-and-geo-schema-generator` (`src/main.py`).

Generates:
1. Production-ready `/llms.txt` markdown index (`llmstxt.org` spec) from live homepage + navigation/sitemap links.
2. Ready-to-embed `<script type="application/ld+json">` Schema.org block (`Organization`, `MedicalClinic`, etc.).
3. Recommended AI Search (`OAI-SearchBot`, `ChatGPT-User`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`) `robots.txt` snippet.
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import html as html_lib
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)
D28_RE = re.compile(r"(huay\s*yai|huayyai|villas-huayyai)", re.IGNORECASE)
VALID_ENTITIES = frozenset({
    "Organization",
    "MedicalClinic",
    "SoftwareApplication",
    "OnlineStore",
    "ProfessionalService",
})
SKIP_EXT_RE = re.compile(r"\.(?:png|jpe?g|webp|gif|svg|ico|css|js|woff2?|ttf|pdf|zip|mp4|xml)$", re.I)


def _ssl_ctx() -> ssl.SSLContext:
    return ssl.create_default_context()


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _fetch_text(url: str, timeout: float = 10.0, max_bytes: int = 350_000) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,application/xml,text/plain;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout, context=_ssl_ctx()) as resp:
        status = getattr(resp, "status", 200)
        body = resp.read(max_bytes).decode("utf-8", errors="ignore")
        return int(status), body


def _fetch_optional(url: str, timeout: float = 6.0) -> str:
    try:
        st, txt = _fetch_text(url, timeout=timeout, max_bytes=180_000)
        return txt if 200 <= st < 300 else ""
    except Exception:
        return ""


class _HomepageExtractor(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_host = urllib.parse.urlsplit(base_url).netloc.lower().lstrip("www.")
        self._in_title = False
        self._in_h1 = False
        self._current_a_href = ""
        self._current_a_text: list[str] = []
        self.title_parts: list[str] = []
        self.h1_parts: list[str] = []
        self.meta: dict[str, str] = {}
        self.has_json_ld = False
        self.has_noindex = False
        self.links: list[tuple[str, str]] = []
        self.social_links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tl = tag.lower()
        amap = {k.lower(): (v or "").strip() for k, v in attrs}
        if tl == "title":
            self._in_title = True
        elif tl == "h1" and not self.h1_parts:
            self._in_h1 = True
        elif tl == "script" and "ld+json" in amap.get("type", "").lower():
            self.has_json_ld = True
        elif tl == "meta":
            name = (amap.get("name") or amap.get("property") or "").lower()
            content = amap.get("content", "")
            if name and content and name not in self.meta:
                self.meta[name] = content
            if name == "robots" and "noindex" in content.lower():
                self.has_noindex = True
        elif tl == "a":
            href = amap.get("href", "")
            if href and not href.startswith(("#", "javascript:", "mailto:", "tel:")):
                self._current_a_href = urllib.parse.urljoin(self.base_url, href)
                self._current_a_text = []

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        if tl == "title":
            self._in_title = False
        elif tl == "h1":
            self._in_h1 = False
        elif tl == "a" and self._current_a_href:
            full_u = self._current_a_href.split("#", 1)[0].strip()
            label = " ".join(" ".join(self._current_a_text).split()).strip()
            self._current_a_href = ""
            self._current_a_text = []
            sp = urllib.parse.urlsplit(full_u)
            host = sp.netloc.lower().lstrip("www.")
            if sp.scheme not in ("http", "https"):
                return
            if any(soc in host for soc in ("facebook.com", "instagram.com", "linkedin.com", "x.com", "twitter.com", "youtube.com")):
                if full_u not in self.social_links and len(self.social_links) < 6:
                    self.social_links.append(full_u)
                return
            if host == self.base_host and not SKIP_EXT_RE.search(sp.path):
                self.links.append((full_u, label))

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        elif self._in_h1:
            self.h1_parts.append(data)
        if self._current_a_href:
            self._current_a_text.append(data)


def _humanize_slug(url: str) -> str:
    path = urllib.parse.urlsplit(url).path.strip("/")
    if not path:
        return "Homepage"
    last = path.split("/")[-1]
    clean = re.sub(r"[-_]+", " ", re.sub(r"\.[a-z0-9]+$", "", last, flags=re.I)).strip()
    return clean.title() if clean else "Overview"


def _parse_sitemap_urls(xml_text: str, base_host: str, limit: int = 20) -> list[str]:
    out: list[str] = []
    for loc in re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", xml_text or "", flags=re.I):
        u = html_lib.unescape(loc.strip())
        sp = urllib.parse.urlsplit(u)
        if sp.netloc.lower().lstrip("www.") == base_host and not SKIP_EXT_RE.search(sp.path):
            if u not in out:
                out.append(u)
            if len(out) >= limit:
                break
    return out


def build_geo_pack_from_html(
    target_url: str,
    homepage_html: str,
    *,
    sitemap_xml: str = "",
    existing_llms_txt: str = "",
    entity_type: str = "Organization",
    max_links: int = 12,
) -> dict[str, Any]:
    if D28_RE.search(target_url) or D28_RE.search(homepage_html[:20_000]):
        return {"ok": False, "target": target_url, "error": "D28_QUARANTINED_TARGET"}

    ent = entity_type if entity_type in VALID_ENTITIES else "Organization"
    sp0 = urllib.parse.urlsplit(target_url)
    origin = f"{sp0.scheme or 'https'}://{sp0.netloc}"
    base_host = sp0.netloc.lower().lstrip("www.")

    ext = _HomepageExtractor(origin)
    ext.feed(homepage_html or "")

    raw_title = " ".join(" ".join(ext.title_parts).split()).strip()
    og_site = ext.meta.get("og:site_name", "").strip()
    h1_text = " ".join(" ".join(ext.h1_parts).split()).strip()
    brand_title = og_site or (raw_title.split("|")[0].split("–")[0].split(" - ")[0].strip()) or h1_text or base_host
    desc = (
        ext.meta.get("description")
        or ext.meta.get("og:description")
        or h1_text
        or f"Official website and documentation index for {brand_title} ({origin})."
    )
    desc = " ".join(desc.split()).strip()[:320]
    og_img = ext.meta.get("og:image", "").strip()

    curated: list[tuple[str, str]] = []
    seen_u: set[str] = {origin.rstrip("/"), target_url.rstrip("/")}

    for u, lbl in ext.links:
        nu = u.split("?", 1)[0].rstrip("/")
        if not nu or nu in seen_u:
            continue
        clean_lbl = lbl if (3 <= len(lbl) <= 75) else _humanize_slug(nu)
        if clean_lbl.lower() in ("read more", "learn more", "click here", "more", "home"):
            clean_lbl = _humanize_slug(nu)
        seen_u.add(nu)
        curated.append((clean_lbl, nu))
        if len(curated) >= max_links:
            break

    if len(curated) < max_links and sitemap_xml:
        for su in _parse_sitemap_urls(sitemap_xml, base_host, limit=max_links * 2):
            nu = su.split("?", 1)[0].rstrip("/")
            if nu not in seen_u:
                seen_u.add(nu)
                curated.append((_humanize_slug(nu), nu))
                if len(curated) >= max_links:
                    break

    llms_lines = [
        f"# {brand_title}",
        "",
        f"> {desc}",
        "",
        "## Core Pages & Resources",
        f"- [Homepage]({origin}): {raw_title or brand_title}",
    ]
    for lbl, nu in curated[:max_links]:
        llms_lines.append(f"- [{lbl}]({nu})")
    llms_txt_out = "\n".join(llms_lines) + "\n"

    schema_obj: dict[str, Any] = {
        "@context": "https://schema.org",
        "@type": ent,
        "name": brand_title,
        "url": origin,
        "description": desc,
    }
    if og_img.startswith(("http://", "https://")):
        schema_obj["image"] = og_img
    if ext.social_links:
        schema_obj["sameAs"] = ext.social_links

    json_ld_pretty = json.dumps(schema_obj, ensure_ascii=False, indent=2)
    json_ld_tag = f'<script type="application/ld+json">\n{json_ld_pretty}\n</script>'

    robots_snippet = (
        "# AI Search & Answer Engine Citation Access (GEO / AEO)\n"
        "User-agent: OAI-SearchBot\nAllow: /\n\n"
        "User-agent: ChatGPT-User\nAllow: /\n\n"
        "User-agent: ClaudeBot\nAllow: /\n\n"
        "User-agent: PerplexityBot\nAllow: /\n\n"
        "User-agent: Google-Extended\nAllow: /\n"
    )

    has_existing_llms = bool(existing_llms_txt and "#" in existing_llms_txt[:400] and "<html" not in existing_llms_txt[:400].lower())
    receipt = hashlib.sha256(f"{origin}|{brand_title}|{len(curated)}|{llms_txt_out}".encode("utf-8")).hexdigest()

    return {
        "ok": True,
        "target": target_url,
        "origin": origin,
        "ts_utc": _utc_now(),
        "site_title": brand_title,
        "entity_type": ent,
        "pages_indexed": len(curated) + 1,
        "existing_llms_txt": has_existing_llms,
        "existing_json_ld": ext.has_json_ld,
        "critical_noindex_detected": ext.has_noindex,
        "llms_txt": llms_txt_out,
        "json_ld_object": schema_obj,
        "json_ld_script_tag": json_ld_tag,
        "robots_txt_ai_snippet": robots_snippet,
        "receipt_sha256": receipt,
    }


def generate_batch(actor_input: dict[str, Any]) -> list[dict[str, Any]]:
    urls = [str(u).strip() for u in (actor_input.get("targetUrls") or []) if str(u).strip()][:10]
    ent = str(actor_input.get("entityType") or "Organization").strip()
    max_links = max(3, min(25, int(actor_input.get("maxLinksPerSite") or 12)))

    out: list[dict[str, Any]] = []
    for u in urls:
        if not u.startswith(("http://", "https://")):
            u = "https://" + u
        if D28_RE.search(u):
            out.append({"ok": False, "target": u, "error": "D28_QUARANTINED_TARGET"})
            continue
        try:
            sp = urllib.parse.urlsplit(u)
            origin = f"{sp.scheme}://{sp.netloc}"
            _, home_html = _fetch_text(u)
            existing_llms = _fetch_optional(f"{origin}/llms.txt")
            sitemap_xml = _fetch_optional(f"{origin}/sitemap.xml")
            out.append(
                build_geo_pack_from_html(
                    u,
                    home_html,
                    sitemap_xml=sitemap_xml,
                    existing_llms_txt=existing_llms,
                    entity_type=ent,
                    max_links=max_links,
                )
            )
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            out.append({"ok": False, "target": u, "error": f"{type(exc).__name__}:{exc}"})
    return out


async def _run_apify_cloud() -> None:
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        actor_input = await Actor.get_input() or {}
        charge_ppe = bool(actor_input.get("chargePayPerEvent", True))
        results = generate_batch(actor_input)
        for item in results:
            await Actor.push_data(item)
            if charge_ppe and item.get("ok") and hasattr(Actor, "charge"):
                try:
                    await Actor.charge(event_name="llms-pack-generated", count=1)
                except Exception:
                    pass


        await Actor.set_value("SUMMARY", {"ok": True, "processed_count": len(results), "ok_count": sum(1 for x in results if x.get("ok"))})
def selftest() -> int:
    sample_html = """
    <html><head>
      <title>Acme Fertility Bangkok | Accredited IVF Center</title>
      <meta name="description" content="International JCI-accredited IVF and fertility clinic in Bangkok." />
      <meta name="robots" content="noindex" />
    </head><body>
      <h1>Acme Fertility Center</h1>
      <a href="/ivf-packages">IVF Treatment Packages</a>
      <a href="/our-doctors">Embryology & Doctors</a>
      <a href="https://www.facebook.com/acmefertility">Facebook</a>
    </body></html>
    """
    pack = build_geo_pack_from_html(
        "https://acmefertility.example.com",
        sample_html,
        entity_type="MedicalClinic",
        max_links=8,
    )
    assert pack["ok"] is True
    assert pack["critical_noindex_detected"] is True
    assert "# Acme Fertility Bangkok" in pack["llms_txt"]
    assert "https://acmefertility.example.com/ivf-packages" in pack["llms_txt"]
    assert pack["json_ld_object"]["@type"] == "MedicalClinic"

    d28_pack = build_geo_pack_from_html("https://huayyai-villas.example.com", "<html></html>")
    assert d28_pack["ok"] is False and d28_pack["error"] == "D28_QUARANTINED_TARGET"

    print("SELFTEST PASS apify_llms_txt_geo_generator v0.1 (llms.txt + Schema.org JSON-LD + AI robots.txt)")
    return 0


def main() -> int:
    local_stop = Path(__file__).resolve().parents[3] / "STOP"
    if local_stop.is_file():
        print(json.dumps({"ok": False, "error": "D10 STOP active"}))
        return 2

    ap = argparse.ArgumentParser(description="Apify Zero-Proxy llms.txt & GEO Schema Builder")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--input-json", type=str, default="")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if args.input_json.strip():
        out = generate_batch(json.loads(args.input_json))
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

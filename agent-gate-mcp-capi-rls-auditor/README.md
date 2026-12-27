# Agent-Gate 4-in-1 Auditor: AI Visibility (`llms.txt` / GEO), Meta CAPI, MCP Security & Supabase RLS

Fast, deterministic, **zero-proxy** passive HTTP/JSON diagnostic Actor built for SEO/GEO agencies, SaaS security teams, growth engineers, and AI agent builders.

Because every check performs strictly passive public HTTP `GET` or static JSON schema analysis (zero headless browser bloat, zero residential proxy burn, zero intrusive probing), runs finish in **1–3 seconds** with cryptographic `SHA-256` verification receipts.

---

## Four Audit Modes in One Actor

1. **`ai_visibility_geo_llms` (AI Search / AEO / GEO Readiness)**
   - Parses `/robots.txt` rules across **`GPTBot`**, **`OAI-SearchBot`** (ChatGPT Search), **`ChatGPT-User`**, **`ClaudeBot`**, **`PerplexityBot`**, and **`Google-Extended`**.
   - Verifies `/llms.txt` markdown index availability for clean LLM citation ingestion.
   - Detects missing `application/ld+json` Schema.org entity markup and accidental production `<meta name="robots" content="noindex">` blockers.

2. **`url_telemetry_capi` (Ad Telemetry, Meta CAPI & Frontend Leak Check)**
   - Detects pre-consent Meta Pixel (`fbq('init', ...)`) firing in initial HTML prior to CMP gating.
   - Flags missing `eventID` / `event_id` browser-to-server Conversions API (CAPI) deduplication keys.
   - Scans initial HTML for accidentally exposed live API secret prefixes (`sk_live_`, OpenAI `sk-proj-`, Supabase `service_role` JWTs) and missing `Strict-Transport-Security` (HSTS) headers.

3. **`mcp_manifest_security` (Model Context Protocol Tool-Poisoning & Pinning)**
   - Audits raw MCP `tools/list` JSON or remote `mcp.json` manifests for prompt-injection directives inside tool descriptions, unguarded mutating verbs (`delete`, `drop`, `transfer`, `pay`, `refund` without confirmation/dry-run guards), and non-HTTPS endpoints (`CVE-2025-58444`).
   - Outputs a canonical **TOFU `SHA-256` schema pin** so agent harnesses can detect silent rug-pull mutations.

4. **`supabase_openapi_surface` (Public PostgREST / RLS Exposure Surface)**
   - Passively checks whether a public Supabase `/rest/v1/` endpoint exposes an unauthenticated PostgREST OpenAPI table schema (`CVE-2025-48757` surface) or leaked `service_role` credentials in public frontend bundles.

---

## Example Output Item (Dataset JSON)

```json
{
  "ok": true,
  "target": "https://example.com",
  "mode": "ai_visibility_geo_llms",
  "ts_utc": "2026-12-27T14:18:34+00:00",
  "ai_crawler_access": {
    "GPTBot": "ALLOWED_EXPLICIT",
    "OAI-SearchBot": "ALLOWED_EXPLICIT",
    "ChatGPT-User": "ALLOW_DEFAULT",
    "ClaudeBot": "ALLOWED_EXPLICIT",
    "PerplexityBot": "ALLOW_DEFAULT",
    "Google-Extended": "ALLOW_DEFAULT"
  },
  "has_llms_txt": true,
  "has_json_ld_schema": true,
  "score": 100,
  "grade": "A",
  "findings_count": 0,
  "findings": [],
  "receipt_sha256": "44d2c5476e3237dabfdf6c0ae395898e64a862811183d95cdfe6f0b04d4b5bfb"
}
```

## Disclaimer
Engineering QA & passive static/telemetry diagnostic only (not legal advice). Consult qualified legal counsel for formal regulatory compliance.

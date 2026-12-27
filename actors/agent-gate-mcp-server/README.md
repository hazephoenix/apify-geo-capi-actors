# `agent-gate` Remote Streamable-HTTP MCP Server (`v2.6.0`)

Standby **Streamable HTTP MCP Server (`/mcp`)** powered by [`agent-gate` `v2.6.0`](https://github.com/hazephoenix/agent-gate) for Claude, ChatGPT, Cursor, Codex, Manus, and Antigravity agents.

## Exposed Read-Only MCP Tools (`POST /mcp`)
1. `audit_live_url_geo_capi` — Passively audits a public `https://` website for `/llms.txt`, `Schema.org JSON-LD`, AI crawler `robots.txt` blocks (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`), Meta Pixel CAPI `eventID` deduplication, `HSTS`, and `DMARC` DNS policy (with strict SSRF non-global IP protection).
2. `audit_code_snippet` — Deterministic static security gate for Supabase RLS (`CVE-2025-48757`), unrevoked `SECURITY DEFINER` dynamic SQL RPCs, Stripe/Paddle webhook HMAC & idempotency, and client-exposed `service_role` keys.
3. `audit_mcp_manifest` — Audits `tools/list` JSON manifests for split prompt-injection strings, deceptive `readOnlyHint: true` on mutating verbs, and computes canonical TOFU `SHA-256` pins.

# DMARC, SPF, DKIM, MX & BIMI Email Deliverability Bulk Auditor

**Zero-proxy, zero-CAPTCHA bulk DNS email deliverability & anti-spoofing auditor** built for Klaviyo/Shopify retention agencies, cold-email outbound teams, MSPs, and security engineers.

## What It Audits (Up to 50 Domains per Run in Seconds)
- **DMARC (`_dmarc.<domain>`)**: Detects missing DMARC, unenforced `p=none`, partial `pct < 100` rollouts, missing `rua` aggregate reporting, and subdomain `sp=` gaps (Gmail & Yahoo bulk sender compliance).
- **SPF (`v=spf1`) & RFC 7208 10-Lookup Limit**: Counts DNS-querying mechanisms (`include:`, `a`, `mx`, `ptr`, `exists:`, `redirect=`) to catch silent **SPF PermError (>10 lookups)**, multiple conflicting SPF records, and dangerous `+all`.
- **DKIM Selector Auto-Discovery**: Probes standard production selectors (`google`, `selector1`, `selector2`, `k1`, `s1`, `s2`, `kl`, `kl2`, `default`, `mail`) plus any custom selectors you supply.
- **MX Provider Fingerprinting**: Identifies Google Workspace, Microsoft 365, Proofpoint, Mimecast, Cloudflare Email Routing, Zoho, Proton, Fastmail, or custom SMTP gateways.
- **BIMI (`default._bimi.<domain>`) & MTA-STS (`_mta-sts.<domain>`)**: Checks brand logo indicators and TLS transport enforcement.

## Example Input
```json
{
  "domains": [
    "stripe.com",
    "shopify.com",
    "klaviyo.com"
  ],
  "customDkimSelectors": ["brevo1", "em1"]
}
```

## Example Output Item
```json
{
  "ok": true,
  "domain": "stripe.com",
  "deliverability_score": 100,
  "grade": "A",
  "mx_provider": "Google Workspace",
  "dmarc_policy": "reject",
  "dmarc_pct": 100,
  "spf_present": true,
  "spf_dns_lookups": 3,
  "dkim_selectors_found": ["google"],
  "has_bimi": true,
  "has_mta_sts": true,
  "issues_count": 0,
  "issues": [],
  "receipt_sha256": "..."
}
```

## Need a 48-Hour DMARC, SPF & Klaviyo Deliverability Fix?
Built by [`agent-gate`](https://github.com/hazephoenix/agent-gate) · [hazephoenix.github.io](https://hazephoenix.github.io/). For fixed-scope 48h DMARC graduation (`p=none -> p=reject`), SPF flattening, and Server-Side Meta CAPI sprints, reach out at `guardeden@gmail.com`.

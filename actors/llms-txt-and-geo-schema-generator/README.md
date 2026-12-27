# llms.txt Generator & AI Search (GEO / AEO) JSON-LD Schema Builder

Fast, deterministic, **zero-proxy** AI Search Optimization (AEO / GEO) generator for websites, clinics, SaaS products, agencies, and e-commerce brands.

Passively fetches a domain's public homepage, navigation structure, and `/sitemap.xml` (if available) over lightweight HTTP `GET` requests — **zero headless browser overhead, zero proxy cost** — and outputs three ready-to-deploy production artifacts per domain:

1. **`llms_txt` (`/llms.txt` Markdown Index):** Clean, structured Markdown directory following the `llmstxt.org` specification (`# Brand Title`, `> Summary`, categorized core URLs with clean titles) ready for ChatGPT Search (`OAI-SearchBot`), Claude (`ClaudeBot`), and Perplexity (`PerplexityBot`).
2. **`json_ld_schema` (`application/ld+json` Snippet):** Validated Schema.org entity block (`Organization`, `MedicalClinic`, `SoftwareApplication`, `OnlineStore`, or `ProfessionalService`) extracted from the live site's canonical title, description, logo/OG image, and social/contact links.
3. **`robots_txt_ai_snippet`:** Recommended `robots.txt` rules allowing verified AI search/citation bots while keeping unwanted bulk training scrapers separated if desired.

---

## Example Dataset Output

```json
{
  "ok": true,
  "target": "https://example.com",
  "site_title": "Example Brand",
  "entity_type": "Organization",
  "pages_indexed": 10,
  "existing_llms_txt": false,
  "existing_json_ld": true,
  "llms_txt": "# Example Brand\n\n> Concise factual summary...\n\n## Core Pages\n- [Pricing](https://example.com/pricing)\n",
  "json_ld_script_tag": "<script type=\"application/ld+json\">\n{ ... }\n</script>",
  "robots_txt_ai_snippet": "User-agent: OAI-SearchBot\nAllow: /\n..."
}
```

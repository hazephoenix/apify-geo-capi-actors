#!/usr/bin/env python3
"""
agent_gate_mcp_server.py — Zero-Dependency Dual-Transport (Stdio + Streamable HTTP) MCP Server
for agent-gate v2.6.0. Pure Python 3.10+ stdlib only.

Supports:
- Local Stdio MCP (`python3 agent_gate_mcp_server.py`) for Claude Code, Cursor, Codex, Antigravity.
- Remote Streamable HTTP MCP (`python3 agent_gate_mcp_server.py --http --port 8080`) for Apify Standby,
  Claude Connectors, ChatGPT Apps, and Official MCP Registry (`POST /mcp`, `GET /health`, `GET /.well-known/mcp.json`).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import agent_gate  # noqa: E402

SUPPORTED_PROTOCOLS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2025-03-26"
UA = "agent-gate-mcp/2.6.0 (+https://github.com/hazephoenix/agent-gate)"

LOCAL_DIR_TOOL: dict[str, Any] = {
    "name": "audit_directory",
    "description": (
        "Run deterministic zero-cloud static security & telemetry gates across a local repository directory "
        "(Supabase RLS CVE-2025-48757 & unrevoked SECURITY DEFINER dynamic SQL RPCs with cross-migration folding, "
        "MCP tool-poisoning, Stripe/Paddle webhook HMAC & idempotency, exposed service_role keys, and Meta CAPI leaks)."
    ),
    "annotations": {
        "title": "Audit Local Codebase Directory",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
    "inputSchema": {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Path to repository or directory to scan."},
            "target_name": {"type": "string", "description": "Optional human-readable project label."},
        },
        "required": ["path"],
    },
}

REMOTE_SAFE_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_code_snippet",
        "description": (
            "Audit a raw SQL, TypeScript, JavaScript, Python, or HTML snippet for Supabase RLS gaps, "
            "unrevoked SECURITY DEFINER dynamic SQL RPCs, unverified payment webhooks, and Meta CAPI deduplication issues."
        ),
        "annotations": {
            "title": "Audit Raw Code or SQL Snippet",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Raw SQL/TS/JS/Py/HTML source text."},
                "filename": {"type": "string", "description": "Logical filename (e.g. 'schema.sql' or 'webhook.ts')."},
            },
            "required": ["code"],
        },
    },
    {
        "name": "audit_mcp_manifest",
        "description": (
            "Audit an MCP tools/list JSON manifest for split prompt-injection payloads, deceptive readOnlyHint "
            "on mutating verbs, ANSI/Bidi terminal spoofing, and verify or compute a canonical TOFU SHA-256 pin."
        ),
        "annotations": {
            "title": "Audit MCP Tools Manifest & Compute TOFU SHA-256 Pin",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest_json": {"type": "string", "description": "Raw JSON string containing `{\"tools\": [...]}`."},
                "expected_sha256": {"type": "string", "description": "Optional expected TOFU SHA-256 hash."},
            },
            "required": ["manifest_json"],
        },
    },
    {
        "name": "audit_live_url_geo_capi",
        "description": (
            "Passively audit a public HTTPS website for AI Search Visibility (/llms.txt, Schema.org JSON-LD, "
            "GPTBot/ClaudeBot/PerplexityBot robots.txt blocks), Meta Pixel CAPI eventID deduplication, HSTS, and DMARC DNS policy."
        ),
        "annotations": {
            "title": "Passive Website AI-Visibility (GEO), CAPI & DMARC Audit",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public HTTPS website root URL (e.g. 'https://example.com')."},
            },
            "required": ["url"],
        },
    },
]


def validate_public_https_url(raw_url: str) -> str:
    u = (raw_url or "").strip()
    if not u.startswith("https://"):
        raise ValueError("Only public https:// URLs are permitted (SSRF guard).")
    sp = urllib.parse.urlsplit(u)
    host = (sp.hostname or "").strip().lower()
    if not host or host in ("localhost", "ip6-localhost") or host.endswith((".local", ".internal", ".localhost")):
        raise ValueError(f"Blocked non-public hostname: {host}")
    try:
        infos = socket.getaddrinfo(host, sp.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise ValueError(f"No DNS records for {host}")
    for info in infos:
        ip_obj = ipaddress.ip_address(info[4][0])
        if not ip_obj.is_global:
            raise ValueError(f"SSRF guard blocked non-global IP address for {host}: {ip_obj}")
    return u


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        full_new = urllib.parse.urljoin(req.full_url, newurl)
        validate_public_https_url(full_new)
        return super().redirect_request(req, fp, code, msg, headers, full_new)


def _safe_https_get(url: str, timeout: float = 8.0, max_bytes: int = 280_000) -> tuple[int, dict[str, str], str]:
    clean_u = validate_public_https_url(url)
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _SafeRedirectHandler)
    req = urllib.request.Request(clean_u, headers={"User-Agent": UA, "Accept": "text/html,text/plain,application/json;q=0.9,*/*;q=0.8"})
    with opener.open(req, timeout=timeout) as resp:
        st = int(getattr(resp, "status", 200))
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.read(max_bytes).decode("utf-8", errors="ignore")
        return st, hdrs, body


def _check_dmarc_doh(domain: str) -> dict[str, Any]:
    dom = domain.lower().lstrip("www.")
    q_url = f"https://cloudflare-dns.com/dns-query?name=_dmarc.{urllib.parse.quote(dom)}&type=TXT"
    try:
        req = urllib.request.Request(q_url, headers={"Accept": "application/dns-json", "User-Agent": UA})
        with urllib.request.urlopen(req, timeout=4.5) as resp:
            data = json.loads(resp.read(32_000).decode("utf-8", errors="ignore"))
        txts = [str(a.get("data") or "").strip('"') for a in (data.get("Answer") or []) if "v=DMARC1" in str(a.get("data") or "")]
        if not txts:
            return {"has_dmarc": False, "policy": "missing", "record": ""}
        rec = txts[0]
        m_p = re.search(r"\bp=([a-zA-Z]+)", rec)
        return {"has_dmarc": True, "policy": (m_p.group(1).lower() if m_p else "unknown"), "record": rec[:220]}
    except Exception:
        return {"has_dmarc": None, "policy": "lookup_skipped", "record": ""}


def run_live_url_geo_capi_audit(raw_url: str) -> dict[str, Any]:
    clean_u = validate_public_https_url(raw_url)
    sp = urllib.parse.urlsplit(clean_u)
    origin = f"https://{sp.netloc}"
    st, hdrs, home_html = _safe_https_get(clean_u)

    robots_txt = ""
    try:
        rst, _, rbody = _safe_https_get(f"{origin}/robots.txt", timeout=5.0, max_bytes=100_000)
        if 200 <= rst < 300:
            robots_txt = rbody
    except Exception:
        pass

    has_llms_txt = False
    try:
        lst, lhdrs, lbody = _safe_https_get(f"{origin}/llms.txt", timeout=5.0, max_bytes=100_000)
        ctype = lhdrs.get("content-type", "").lower()
        if 200 <= lst < 300 and ("markdown" in ctype or "text/plain" in ctype or ("#" in lbody[:400] and "<html" not in lbody[:400].lower())):
            has_llms_txt = True
    except Exception:
        pass

    low = home_html.lower()
    has_json_ld = "application/ld+json" in low
    has_hsts = "strict-transport-security" in hdrs
    has_noindex = bool(re.search(r'<meta[^>]+name=["\']robots["\'][^>]+content=["\'][^"\']*noindex', home_html, re.I))
    meta_pixels = sorted(set(re.findall(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{8,20})['\"]", home_html)))
    if not meta_pixels and ("fbevents.js" in low or "facebook_pixel" in low):
        meta_pixels = ["detected_via_loader"]
    has_event_id = ("eventid" in low) or ("event_id" in low)

    blocked_ai = [
        bot for bot in ("GPTBot", "OAI-SearchBot", "ClaudeBot", "PerplexityBot", "Google-Extended")
        if robots_txt and re.search(rf"User-agent:\s*{re.escape(bot)}\s+Disallow:\s*/\s*$", robots_txt, re.I | re.M)
    ]
    dmarc = _check_dmarc_doh(sp.hostname or "")

    findings: list[dict[str, str]] = []
    if has_noindex:
        findings.append({"gate": "geo_visibility", "severity": "CRITICAL", "target": clean_u, "issue": "Homepage serves <meta name='robots' content='noindex'>", "fix": "Remove production noindex meta directive and add CI header check."})
    if blocked_ai:
        findings.append({"gate": "geo_visibility", "severity": "HIGH", "target": f"{origin}/robots.txt", "issue": f"robots.txt blocks AI citation crawlers: {', '.join(blocked_ai)}", "fix": "Allow OAI-SearchBot, ClaudeBot, PerplexityBot & Google-Extended for AI search citations."})
    if not has_llms_txt:
        findings.append({"gate": "geo_visibility", "severity": "MEDIUM", "target": f"{origin}/llms.txt", "issue": "Missing /llms.txt structured markdown index for AI assistants", "fix": "Publish a curated /llms.txt catalog/entity index."})
    if not has_json_ld:
        findings.append({"gate": "geo_visibility", "severity": "MEDIUM", "target": clean_u, "issue": "Homepage missing application/ld+json Schema.org entity markup", "fix": "Embed Organization / MedicalClinic / OnlineStore Schema.org JSON-LD."})
    if meta_pixels and not has_event_id:
        findings.append({"gate": "meta_capi_dedup", "severity": "HIGH", "target": clean_u, "issue": "Active Meta Pixel detected without visible browser-to-server eventID CAPI deduplication", "fix": "Wire deterministic event_id across browser Pixel and server-side Meta CAPI."})
    if dmarc.get("has_dmarc") is False or dmarc.get("policy") == "none":
        findings.append({"gate": "email_dmarc", "severity": "MEDIUM", "target": sp.hostname or clean_u, "issue": f"Domain DMARC policy is '{dmarc.get('policy')}' (bulk sender deliverability & spoofing risk)", "fix": "Publish `_dmarc` TXT with `v=DMARC1; p=quarantine;` (or `p=reject`) aligned with SPF/DKIM."})
    if not has_hsts:
        findings.append({"gate": "transport_security", "severity": "LOW", "target": clean_u, "issue": "Root HTTPS response omits Strict-Transport-Security (HSTS)", "fix": "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`."})

    bundle = agent_gate.build_report_bundle(clean_u, findings, scanned_files=1)
    bundle["http_status"] = st
    bundle["telemetry"] = {
        "has_llms_txt": has_llms_txt,
        "has_json_ld": has_json_ld,
        "has_hsts": has_hsts,
        "blocked_ai_bots": blocked_ai,
        "meta_pixels": meta_pixels,
        "dmarc": dmarc,
    }
    return bundle


def get_active_tools(allow_local_fs: bool = True) -> list[dict[str, Any]]:
    if allow_local_fs:
        return [LOCAL_DIR_TOOL, *REMOTE_SAFE_TOOLS]
    return list(REMOTE_SAFE_TOOLS)


def handle_jsonrpc_request(req: dict[str, Any], *, allow_local_fs: bool = True) -> dict[str, Any] | None:
    method = str(req.get("method") or "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method.startswith("notifications/") or req_id is None:
        return None

    if method == "initialize":
        client_ver = str(params.get("protocolVersion") or "")
        neg_ver = client_ver if client_ver in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": neg_ver,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agent-gate", "version": agent_gate.VERSION},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": get_active_tools(allow_local_fs=allow_local_fs)}}

    if method == "tools/call":
        tname = str(params.get("name") or "")
        args = params.get("arguments") or {}
        try:
            if tname == "audit_directory":
                if not allow_local_fs:
                    raise PermissionError("audit_directory is disabled on remote HTTP MCP endpoints; use audit_code_snippet or audit_live_url_geo_capi.")
                target_p = Path(str(args.get("path") or ".")).expanduser().resolve()
                if not target_p.is_dir():
                    raise ValueError(f"Directory not found: {target_p}")
                scan = agent_gate.scan_directory(target_p)
                bundle = agent_gate.build_report_bundle(
                    str(args.get("target_name") or target_p.name),
                    scan["findings"],
                    scanned_files=scan["scanned_files"],
                )
            elif tname == "audit_code_snippet":
                fname = str(args.get("filename") or "snippet.sql")
                res = agent_gate.audit_code_and_telemetry(str(args.get("code") or ""), source_label=fname)
                bundle = agent_gate.build_report_bundle(fname, res["findings"], scanned_files=1)
            elif tname == "audit_mcp_manifest":
                parsed = json.loads(str(args.get("manifest_json") or "{}"))
                if isinstance(parsed, list):
                    parsed = {"tools": parsed}
                res = agent_gate.audit_mcp_manifest(
                    parsed,
                    expected_sha256=str(args.get("expected_sha256") or ""),
                    source_label="mcp_manifest",
                )
                bundle = agent_gate.build_report_bundle("MCP Manifest", res["findings"], scanned_files=1)
                bundle["tofu_sha256"] = res.get("sha256", "")
            elif tname == "audit_live_url_geo_capi":
                bundle = run_live_url_geo_capi_audit(str(args.get("url") or ""))
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tname}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(bundle, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def make_http_handler(*, allow_local_fs: bool = False):
    class StreamableMCPHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, obj: Any) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization, Mcp-Session-Id")
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization, Mcp-Session-Id")
            self.end_headers()

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/health", "/healthz"):
                self._send_json(200, {"ok": True, "service": "agent-gate-mcp", "version": agent_gate.VERSION, "transport": "streamable-http"})
                return
            if path in ("/.well-known/mcp.json", "/mcp", "/"):
                self._send_json(
                    200,
                    {
                        "name": "io.github.hazephoenix/agent-gate",
                        "version": agent_gate.VERSION,
                        "transport": "streamable-http",
                        "endpoint": "/mcp",
                        "protocolVersions": list(SUPPORTED_PROTOCOLS),
                        "tools": [t["name"] for t in get_active_tools(allow_local_fs=allow_local_fs)],
                        "repository": "https://github.com/hazephoenix/agent-gate",
                    },
                )
                return
            self._send_json(404, {"ok": False, "error": f"Not found: {path}"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path not in ("/mcp", "/"):
                self._send_json(404, {"ok": False, "error": f"Unknown MCP POST endpoint: {path}"})
                return
            length = min(int(self.headers.get("Content-Length") or 0), 2_000_000)
            body = self.rfile.read(length).decode("utf-8", errors="ignore")
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError:
                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                return

            if isinstance(parsed, list):
                resps = [r for item in parsed if isinstance(item, dict) for r in [handle_jsonrpc_request(item, allow_local_fs=allow_local_fs)] if r is not None]
                if not resps:
                    self.send_response(202)
                    self.end_headers()
                    return
                self._send_json(200, resps)
                return

            if not isinstance(parsed, dict):
                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
                return

            resp = handle_jsonrpc_request(parsed, allow_local_fs=allow_local_fs)
            if resp is None:
                self.send_response(202)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                return
            self._send_json(200, resp)

    return StreamableMCPHandler


def serve_http(host: str = "0.0.0.0", port: int = 8080, *, allow_local_fs: bool = False) -> None:
    srv = ThreadingHTTPServer((host, port), make_http_handler(allow_local_fs=allow_local_fs))
    sys.stderr.write(f"[agent-gate-mcp v{agent_gate.VERSION}] Streamable HTTP MCP listening on http://{host}:{port}/mcp\n")
    sys.stderr.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def selftest() -> int:
    # 1. Stdio handler check
    init_r = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
    assert init_r and init_r["result"]["protocolVersion"] == "2025-03-26"
    tools_stdio = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, allow_local_fs=True)
    assert tools_stdio and len(tools_stdio["result"]["tools"]) == 4

    # 2. Streamable HTTP server live localhost round-trip + remote FS isolation + SSRF block
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_http_handler(allow_local_fs=False))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as r:
            h = json.loads(r.read().decode("utf-8"))
            assert h["ok"] is True and h["transport"] == "streamable-http"

        def _rpc(payload: dict[str, Any]) -> dict[str, Any]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                return json.loads(resp.read().decode("utf-8"))

        tl = _rpc({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        tnames = [x["name"] for x in tl["result"]["tools"]]
        assert "audit_directory" not in tnames and "audit_live_url_geo_capi" in tnames

        fs_blk = _rpc({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "audit_directory", "arguments": {"path": "."}}})
        assert fs_blk["result"]["isError"] is True

        ssrf_blk = _rpc({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "audit_live_url_geo_capi", "arguments": {"url": "https://127.0.0.1/"}}})
        assert ssrf_blk["result"]["isError"] is True

        sql_call = _rpc({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "audit_code_snippet",
                "arguments": {
                    "code": "CREATE FUNCTION exec_migration_sql(q TEXT) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN EXECUTE q; END; $$;",
                    "filename": "000_init.sql",
                },
            },
        })
        assert sql_call["result"]["isError"] is False
        b = json.loads(sql_call["result"]["content"][0]["text"])
        assert b["ok"] is False and b["critical_count"] >= 1
    finally:
        srv.shutdown()
        srv.server_close()

    print(f"SELFTEST PASS agent_gate_mcp_server v{agent_gate.VERSION} (stdio + streamable-http)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="agent-gate Zero-Dependency Stdio & Streamable HTTP MCP Server")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--http", action="store_true", help="Run Streamable HTTP MCP Server (/mcp) instead of Stdio")
    ap.add_argument("--host", default="0.0.0.0", help="Bind host for --http mode")
    ap.add_argument("--port", type=int, default=int(os.environ.get("ACTOR_WEB_SERVER_PORT") or os.environ.get("PORT") or 8080))
    ap.add_argument("--allow-local-fs", action="store_true", help="Allow audit_directory in --http mode (local use only)")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.http:
        serve_http(args.host, args.port, allow_local_fs=args.allow_local_fs)
        return 0

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_jsonrpc_request(msg, allow_local_fs=True)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

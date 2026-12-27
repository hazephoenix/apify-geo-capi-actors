#!/usr/bin/env python3
"""
Apify Actor #4 (`agent-gate-mcp-server`): Dual-Mode Standby Streamable-HTTP MCP Server (/mcp) + Batch Auditor.
- When `APIFY_META_ORIGIN == "STANDBY"` (or `--http`), serves Streamable HTTP MCP on `ACTOR_STANDBY_PORT` / `ACTOR_WEB_SERVER_PORT`.
- Otherwise, executes a deterministic batch audit over `targetUrls` and `codeSnippet` and pushes items to Apify Dataset.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import agent_gate  # noqa: E402
import agent_gate_mcp_server  # noqa: E402


def run_batch(actor_input: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    urls = [str(u).strip() for u in (actor_input.get("targetUrls") or []) if str(u).strip()][:10]
    for u in urls:
        if not u.startswith(("http://", "https://")):
            u = "https://" + u
        try:
            out.append(agent_gate_mcp_server.run_live_url_geo_capi_audit(u))
        except Exception as exc:
            out.append({"ok": False, "target": u, "error": str(exc)})
    snippet = str(actor_input.get("codeSnippet") or "").strip()
    if snippet:
        res = agent_gate.audit_code_and_telemetry(snippet, source_label="codeSnippet")
        out.append(agent_gate.build_report_bundle("codeSnippet", res["findings"], scanned_files=1))
    return out


async def _run_apify_batch() -> None:
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        actor_input = await Actor.get_input() or {}
        charge_ppe = bool(actor_input.get("chargePayPerEvent", True))
        items = run_batch(actor_input)
        for item in items:
            await Actor.push_data(item)
            if charge_ppe and hasattr(Actor, "charge"):
                try:
                    await Actor.charge(event_name="mcp-audit-call", count=1)
                except Exception:
                    pass


        await Actor.set_value("SUMMARY", {"ok": True, "processed_count": len(items), "ok_count": sum(1 for x in items if x.get("ok"))})
def selftest() -> int:
    rc = agent_gate_mcp_server.selftest()
    assert rc == 0
    res = run_batch({"codeSnippet": "CREATE TABLE public.items (id int);"})
    assert len(res) == 1 and res[0]["ok"] is False
    print(f"SELFTEST PASS apify_agent_gate_remote_mcp v{agent_gate.VERSION}")
    return 0


def main() -> int:
    local_stop = Path(__file__).resolve().parents[3] / "STOP"
    if local_stop.is_file():
        print(json.dumps({"ok": False, "error": "D10 STOP active"}))
        return 2

    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--http", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    is_standby = args.http or (os.environ.get("APIFY_META_ORIGIN", "").upper() == "STANDBY")
    if is_standby:
        port = int(
            os.environ.get("ACTOR_STANDBY_PORT")
            or os.environ.get("ACTOR_WEB_SERVER_PORT")
            or os.environ.get("PORT")
            or 8080
        )
        agent_gate_mcp_server.serve_http("0.0.0.0", port, allow_local_fs=False)
        return 0

    try:
        import apify  # noqa: F401  # type: ignore[import-not-found]
        asyncio.run(_run_apify_batch())
        return 0
    except ImportError:
        print(json.dumps({"ok": True, "note": "Use --selftest or --http locally"}))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

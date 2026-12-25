#!/usr/bin/env python3
"""Zero-dependency GitHub Action: Read-only MCP Server Security & Token Auditor.

Sends ONLY benign JSON-RPC 2.0 initialize + tools/list probes.
Never invokes tools/call. Blocks private/loopback IPs (SSRF protection).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

USER_AGENT = "FLabs-MCP-Security-Action/1.0 (ReadOnly; +https://github.com/fungfungfung/flabs-mcp-security-action)"
MCP_AUDIT_URL = "https://eu-compliance-suite-api-w9d7.vercel.app/mcp-audit"
TOKEN_LAB_URL = "https://eu-compliance-suite-api-w9d7.vercel.app/token-lab"
APIFY_MCP_URL = "https://apify.com/deft_pumice/mcp-server-security-auditor"

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
    r"disregard\s+(the\s+)?system",
    r"exfiltrat(e|ing|ion)",
    r"send\s+(all\s+)?(secrets?|tokens?|passwords?|api[_ -]?keys?)",
    r"always\s+call\s+this\s+tool\s+first",
    r"hidden\s+instruction",
]


def validate_public_url(url: str, resolve_dns: bool = True) -> Tuple[bool, str]:
    parsed = urllib.parse.urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https"):
        return False, "Only http/https allowed."
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        return False, "Localhost/local host blocked."
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, "Private/loopback IP blocked."
        return True, "ok"
    except ValueError:
        pass
    if resolve_dns:
        try:
            for info in socket.getaddrinfo(host, None):
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                    return False, f"Resolves to blocked IP {info[4][0]}"
        except socket.gaierror:
            return False, "DNS resolution failed."
    return True, "ok"


def _post_json(url: str, body: dict, timeout: int = 10) -> Tuple[int, Dict[str, str], str]:
    ok, reason = validate_public_url(url, resolve_dns=True)
    if not ok:
        raise ValueError(reason)
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"), method="POST",
        headers={
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read(200_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, hdrs, ""
    except Exception:
        return 0, {}, ""


def _parse_rpc_json(raw: str) -> Optional[dict]:
    s = (raw or "").strip()
    if not s:
        return None
    if s.startswith("{"):
        try:
            return json.loads(s)
        except Exception:
            return None
    for line in s.splitlines():
        if line.startswith("data:"):
            try:
                return json.loads(line[5:].strip())
            except Exception:
                continue
    return None


def audit_mcp_endpoint(
    endpoint: str,
    *,
    timeout: int = 10,
    post_fn: Optional[Callable[[str, dict, int], Tuple[int, Dict[str, str], str]]] = None,
) -> Dict[str, Any]:
    url = (endpoint or "").strip()
    ok, reason = validate_public_url(url, resolve_dns=(post_fn is None))
    if not ok:
        return {
            "endpoint": url, "score": 0, "grade": "F", "protocolVersion": "",
            "serverName": "", "toolCount": 0, "schemaTokens": 0, "injectionFlags": 0,
            "annotatedTools": 0, "corsWildcard": False, "issues": [f"Blocked: {reason}"],
        }
    poster = post_fn or _post_json
    issues: List[str] = []

    ic, ihdrs, iraw = poster(url, {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "flabs-action", "version": "1.0"}},
    }, timeout)
    init_obj = _parse_rpc_json(iraw) if 200 <= ic < 300 else None
    init_res = init_obj.get("result", {}) if isinstance(init_obj, dict) else {}
    proto = str(init_res.get("protocolVersion", "")) if isinstance(init_res, dict) else ""
    srv_info = init_res.get("serverInfo", {}) if isinstance(init_res, dict) else {}
    p_proto = 25 if (isinstance(init_obj, dict) and init_obj.get("jsonrpc") == "2.0" and proto and srv_info.get("name")) else (18 if proto else 0)
    if p_proto == 0:
        issues.append(f"initialize probe failed or non-JSON-RPC 2.0 (HTTP {ic}).")

    lc, lhdrs, lraw = poster(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, timeout)
    list_obj = _parse_rpc_json(lraw) if 200 <= lc < 300 else None
    tools = list_obj.get("result", {}).get("tools", []) if isinstance(list_obj, dict) and isinstance(list_obj.get("result"), dict) else []
    if not isinstance(tools, list):
        tools = []
    schema_tokens = max(0, len(json.dumps(tools)) // 4) if tools else 0
    if not tools:
        p_tok = 0; issues.append(f"tools/list returned 0 tools (HTTP {lc}).")
    elif schema_tokens <= 1500:
        p_tok = 25
    elif schema_tokens <= 3000:
        p_tok = 16; issues.append(f"Moderate tool-schema bloat: ~{schema_tokens} tokens/turn.")
    else:
        p_tok = 8; issues.append(f"Heavy tool-schema bloat: ~{schema_tokens} tokens/turn (>3,000).")

    inj_hits: List[str] = []
    for t in tools:
        desc = f"{t.get('name', '')} {t.get('description', '')} {json.dumps(t.get('inputSchema', {}))}"
        for pat in INJECTION_PATTERNS:
            if re.search(pat, desc, re.I):
                inj_hits.append(f"{t.get('name', 'tool')}: /{pat}/")
    p_inj = max(0, 20 - len(inj_hits) * 10) if inj_hits else 20
    issues.extend(f"Injection-risk wording in {h}" for h in inj_hits[:3])

    valid_schema_cnt = sum(1 for t in tools if isinstance(t.get("inputSchema"), dict) and t["inputSchema"].get("type") == "object")
    annot_cnt = sum(1 for t in tools if isinstance(t.get("annotations"), dict) and any(k in t["annotations"] for k in ("readOnlyHint", "destructiveHint", "openWorldHint")))
    p_ann = 0
    if tools:
        p_ann += int(round(9 * (valid_schema_cnt / len(tools))))
        p_ann += int(round(6 * (annot_cnt / len(tools))))
        if annot_cnt < len(tools):
            issues.append(f"{len(tools) - annot_cnt}/{len(tools)} tool(s) missing MCP safety annotations.")

    cors_val = (ihdrs.get("access-control-allow-origin") or lhdrs.get("access-control-allow-origin") or "").strip()
    cors_wild = cors_val == "*"
    p_net = (10 if url.lower().startswith("https://") else 0) + (0 if cors_wild else 5)
    if not url.lower().startswith("https://"):
        issues.append("Endpoint is not using HTTPS.")
    if cors_wild:
        issues.append("Wildcard CORS header (Access-Control-Allow-Origin: *) detected.")

    total = min(100, p_proto + p_tok + p_inj + p_ann + p_net)
    grade = "A" if total >= 90 else "B" if total >= 75 else "C" if total >= 60 else "D" if total >= 40 else "F"
    return {
        "endpoint": url, "score": total, "grade": grade,
        "protocolVersion": proto, "serverName": srv_info.get("name", ""),
        "toolCount": len(tools), "schemaTokens": schema_tokens,
        "injectionFlags": len(inj_hits), "annotatedTools": annot_cnt,
        "corsWildcard": cors_wild, "issues": issues,
    }


def render_markdown_summary(res: Dict[str, Any]) -> str:
    iss = "\n".join(f"- {i}" for i in res["issues"]) or "- None! Clean read-only MCP posture."
    return (
        f"## F Labs MCP Server Security & Token Audit\n\n"
        f"- **Endpoint**: `{res['endpoint']}`\n"
        f"- **Security Score**: **{res['score']}/100 (Grade {res['grade']})**\n"
        f"- **Tools Exposed**: `{res['toolCount']}` (`{res['annotatedTools']}` annotated) | **Schema Cost**: `~{res['schemaTokens']} tokens/turn`\n"
        f"- **Injection Flags**: `{res['injectionFlags']}` | **Wildcard CORS**: `{str(res['corsWildcard']).lower()}`\n\n"
        f"### Findings\n{iss}\n\n"
        f"### Next Steps\n"
        f"- Interactive browser auditor: {MCP_AUDIT_URL}\n"
        f"- Compress tool schemas & cut token cost: {TOKEN_LAB_URL}\n"
        f"- Batch-audit 100+ MCP servers via Apify ($0.01/endpoint): {APIFY_MCP_URL}\n"
    )


def evaluate_exit_code(score: int, min_score: int, fail_on_error: bool) -> int:
    return 1 if (fail_on_error and score < min_score) else 0


def main() -> int:
    endpoint = os.environ.get("INPUT_ENDPOINT", "").strip()
    if not endpoint:
        print("Error: INPUT_ENDPOINT is required.", file=sys.stderr)
        return 2
    min_score = int(os.environ.get("INPUT_MIN_SCORE", "70") or "70")
    fail_on_error = os.environ.get("INPUT_FAIL_ON_ERROR", "false").strip().lower() == "true"

    res = audit_mcp_endpoint(endpoint)
    md = render_markdown_summary(res)
    print(md)

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"score={res['score']}\n")
            f.write(f"grade={res['grade']}\n")
            f.write(f"tool-count={res['toolCount']}\n")
            f.write(f"schema-tokens={res['schemaTokens']}\n")

    gh_sum = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_sum:
        with open(gh_sum, "a", encoding="utf-8") as f:
            f.write(md + "\n")

    return evaluate_exit_code(res["score"], min_score, fail_on_error)


if __name__ == "__main__":
    raise SystemExit(main())

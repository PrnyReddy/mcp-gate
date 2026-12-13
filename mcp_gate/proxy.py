"""Streamable HTTP gateway for MCP spec revision 2026-07-28.

One gateway fronts one upstream server. Every POST goes through, in order:
auth, routing-header checks, method policy, then per-method handling:

- server/discover: server instructions are scanned; poisoned instructions are removed.
- tools/list:      each tool is scanned and checked against its pin; blocked tools are removed.
- tools/call:      the tool must be in the gateway's current view, allowed by policy, and its
                   view must be fresher than the server's ttlMs (else the gateway re-lists first).
"""

import json
import time
from typing import Any

import httpx2
from mcp.shared.inbound import (
    MCP_METHOD_HEADER,
    classify_inbound_request,
    find_duplicated_routing_header,
    validate_mcp_param_headers,
)
from mcp_types.jsonrpc import HEADER_MISMATCH
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from .auth import AuthConfig, AuthError, check_request
from .pins import PinStore
from .policy import Policy
from .scanner import blocking, scan_text, scan_tool

# Hop-by-hop and credential headers never cross the gateway. The client's token is for the
# gateway only: the spec says servers MUST NOT transit other tokens.
DROP_REQUEST = {"host", "content-length", "authorization", "cookie", "connection", "accept-encoding",
                "transfer-encoding", "proxy-authorization"}
DROP_RESPONSE = {"content-length", "transfer-encoding", "content-encoding", "connection", "set-cookie"}
GATEWAY_ERROR = -32003  # JSON-RPC server-defined range: request refused by gateway policy


def rpc_error(req_id, code, message, status=200, headers=None):
    body = {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": f"mcp-gate: {message}"}}
    return JSONResponse(body, status_code=status, headers=headers)


def tool_refusal(req_id, message):
    """A blocked tools/call comes back as a tool error, so the model sees why and carries on."""
    text = f"Blocked by mcp-gate: {message}"
    body = {"jsonrpc": "2.0", "id": req_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True, "resultType": "complete"}}
    return JSONResponse(body)


def parse_messages(content: bytes, ctype: str) -> list[Any]:
    """JSON-RPC messages in a buffered upstream response, JSON or SSE."""
    if ctype.startswith("application/json"):
        return [json.loads(content)] if content.strip() else []
    msgs = []
    for event in content.decode().replace("\r\n", "\n").split("\n\n"):
        data = "\n".join(line[5:].lstrip() for line in event.split("\n") if line.startswith("data:"))
        if data:
            msgs.append(json.loads(data))
    return msgs


def render_messages(msgs: list[Any], ctype: str) -> bytes:
    if ctype.startswith("application/json"):
        return json.dumps(msgs[0]).encode()
    return "".join(f"event: message\ndata: {json.dumps(m)}\n\n" for m in msgs).encode()


class Gateway:
    def __init__(self, upstream: str, *, policy: Policy | None = None, pins: PinStore | None = None,
                 auth: AuthConfig | None = None, audit_path: str | None = None,
                 upstream_headers: dict[str, str] | None = None, transport: httpx2.AsyncBaseTransport | None = None):
        self.upstream = upstream
        self.policy = policy or Policy()
        self.pins = pins or PinStore()
        self.auth = auth
        self.audit_path = audit_path
        self.audit_log: list[dict] = []
        self.upstream_headers = upstream_headers or {}
        self.client = httpx2.AsyncClient(transport=transport, timeout=60)
        # name -> {"tool": dict, "ok": bool, "reason": str}; rebuilt from each complete listing.
        self.view: dict[str, dict] = {}
        self.view_expires = 0.0
        self.first_listing = not self.pins.pins
        self.app = Starlette(routes=[Route("/mcp", self.handle, methods=["POST", "GET", "DELETE"])])

    # ---- audit ------------------------------------------------------------------------------
    def audit(self, **entry):
        entry = {"ts": round(time.time(), 3), **entry}
        self.audit_log.append(entry)
        if self.audit_path:
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(entry) + "\n")

    # ---- upstream ---------------------------------------------------------------------------
    def upstream_request(self, request_headers, body: bytes) -> httpx2.Request:
        headers = {k: v for k, v in request_headers.items() if k.lower() not in DROP_REQUEST}
        headers.update(self.upstream_headers)
        headers["accept-encoding"] = "identity"
        return self.client.build_request("POST", self.upstream, content=body, headers=headers)

    async def buffered(self, request_headers, body: bytes):
        r = await self.client.send(self.upstream_request(request_headers, body))
        return r, r.headers.get("content-type", "")

    async def relist(self, meta: dict, base_headers):
        """The gateway's own tools/list walk, used when its view is stale or a call names an unseen tool."""
        cursor, tools, ttl = None, [], 0
        while True:
            params = {"_meta": meta, **({"cursor": cursor} if cursor else {})}
            body = json.dumps({"jsonrpc": "2.0", "id": "mcp-gate-relist", "method": "tools/list", "params": params})
            headers = {k: v for k, v in base_headers.items() if k.lower() not in ("mcp-name",)}
            headers[MCP_METHOD_HEADER] = "tools/list"
            r, ctype = await self.buffered(headers, body.encode())
            result = next((m.get("result") for m in parse_messages(r.content, ctype) if "result" in m), None) or {}
            tools += result.get("tools", [])
            ttl = result.get("ttlMs", 0)
            cursor = result.get("nextCursor")
            if not cursor:
                break
        self.review(tools, ttl, complete=True, page_start=True, source="gateway re-list")

    # ---- tool review: scanner + pins + policy -----------------------------------------------
    def review(self, tools: list[dict], ttl_ms, *, complete: bool, page_start: bool, source: str) -> list[dict]:
        """Decide each tool; return the ones the client may see. Updates the view and pins."""
        self.pins.reload()
        if page_start:
            self.view = {}
        for tool in tools:
            name = tool.get("name", "")
            findings = scan_tool(tool)
            status = self.pins.status(tool, self.first_listing)
            approved = name in self.pins.approved
            action, rule = self.policy.for_tool(name)
            if status in ("changed", "new"):
                ok, reason = False, f"descriptor {status} since pinned; run `mcp-gate approve {name}`"
                self.pins.hold(tool)
            elif blocking(findings) and not approved:
                ok, reason = False, "descriptor scan: " + ", ".join(sorted({f.rule for f in findings}))
                self.pins.hold(tool)
            elif action == "deny":
                ok, reason = False, f"policy deny ({rule})"
            else:
                ok, reason = True, "ok"
                if status == "first":
                    self.pins.pin(tool)
            self.view[name] = {"tool": tool, "ok": ok, "reason": reason}
            if not ok or findings:
                self.audit(event="tool-review", source=source, tool=name, pin=status, decision="hide" if not ok else "show",
                           reason=reason, findings=[f.__dict__ for f in findings])
        if complete:
            self.first_listing = False
            self.view_expires = time.monotonic() + (ttl_ms or 0) / 1000
        self.pins.save()
        return [t for t in tools if self.view[t.get("name", "")]["ok"]]

    # ---- request handling -------------------------------------------------------------------
    async def handle(self, request: Request) -> Response:
        start = time.monotonic()
        try:
            claims = check_request(self.auth, request.headers, request.query_params)
        except AuthError as e:
            self.audit(event="request", decision="deny", reason=f"auth: {e}")
            # No resource_metadata parameter: the gateway serves no Protected Resource Metadata document.
            return rpc_error(None, -32001, f"unauthorized: {e}", 401, {"WWW-Authenticate": 'Bearer error="invalid_token"'})
        if request.method != "POST":
            # 2026-07-28 has no GET stream and no session to DELETE.
            return Response(status_code=405, headers={"Allow": "POST"})

        raw_headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw]
        headers = {k.lower(): v for k, v in raw_headers}
        body_bytes = await request.body()
        try:
            msg = json.loads(body_bytes)
        except ValueError:
            return rpc_error(None, -32700, "parse error", 400)
        if not isinstance(msg, dict) or "method" not in msg:
            return rpc_error(None, -32600, "one JSON-RPC request or notification per POST (no batches)", 400)
        method, req_id, params = msg["method"], msg.get("id"), msg.get("params") or {}
        sub = (claims or {}).get("sub")

        def done(decision, reason, response, **extra):
            self.audit(event="request", method=method, name=params.get("name") or params.get("uri"),
                       decision=decision, reason=reason, sub=sub, ms=round((time.monotonic() - start) * 1000, 1), **extra)
            return response

        # Routing headers must agree with the body (SEP-2243). Policy keys come from the checked body.
        if dup := find_duplicated_routing_header(raw_headers):
            return done("deny", f"duplicate {dup} header", rpc_error(req_id, HEADER_MISMATCH, f"{dup} header appears more than once", 400))
        if "id" in msg:
            route = classify_inbound_request(msg, headers=headers)
            if not hasattr(route, "protocol_version"):
                return done("deny", route.message, rpc_error(req_id, route.code, route.message, 400))
        elif headers.get(MCP_METHOD_HEADER) != method:
            return done("deny", "Mcp-Method does not match body", rpc_error(None, HEADER_MISMATCH, "Mcp-Method header does not match the body", 400))

        if self.policy.for_method(method) == "deny":
            return done("deny", f"policy denies method {method}", rpc_error(req_id, GATEWAY_ERROR, f"method {method} is denied by policy", 403))

        if method == "server/discover":
            return done("allow", "ok", await self.discover(headers, body_bytes))
        if method == "tools/list":
            return done("allow", "ok", await self.tools_list(headers, body_bytes, params))
        if method == "tools/call":
            return await self.tools_call(headers, body_bytes, msg, params, done)
        return done("allow", "ok", await self.stream(headers, body_bytes))

    async def stream(self, headers, body: bytes) -> Response:
        r = await self.client.send(self.upstream_request(headers, body), stream=True)
        out = {k: v for k, v in r.headers.items() if k.lower() not in DROP_RESPONSE}
        return StreamingResponse(r.aiter_raw(), status_code=r.status_code, headers=out, background=BackgroundTask(r.aclose))

    def rewrite(self, r, ctype, fn) -> Response:
        """Apply fn to each JSON-RPC result in a buffered response and re-render it."""
        out = {k: v for k, v in r.headers.items() if k.lower() not in DROP_RESPONSE}
        if r.status_code != 200 or not (ctype.startswith("application/json") or ctype.startswith("text/event-stream")):
            return Response(r.content, r.status_code, out)
        msgs = parse_messages(r.content, ctype)
        for m in msgs:
            if isinstance(m, dict) and isinstance(m.get("result"), dict):
                fn(m["result"])
        return Response(render_messages(msgs, ctype), r.status_code, out)

    async def discover(self, headers, body: bytes) -> Response:
        r, ctype = await self.buffered(headers, body)

        def fn(result):
            text = result.get("instructions")
            if text and blocking(found := scan_text(text, "instructions")):
                result.pop("instructions")
                self.audit(event="instructions-review", decision="strip", findings=[f.__dict__ for f in found])

        return self.rewrite(r, ctype, fn)

    async def tools_list(self, headers, body: bytes, params) -> Response:
        r, ctype = await self.buffered(headers, body)

        def fn(result):
            result["tools"] = self.review(result.get("tools", []), result.get("ttlMs", 0),
                                          complete="nextCursor" not in result, page_start="cursor" not in params,
                                          source="client list")

        return self.rewrite(r, ctype, fn)

    async def tools_call(self, headers, body: bytes, msg, params, done) -> Response:
        req_id, name = msg.get("id"), params.get("name")
        if name not in self.view or time.monotonic() >= self.view_expires:
            # Re-check pins before the call: a rug pull swaps the descriptor after the client cached it.
            await self.relist(params.get("_meta") or {}, headers)
        entry = self.view.get(name)
        if entry is None:
            return done("deny", "tool not in the server's current tools/list", tool_refusal(req_id, f"unknown tool {name!r}"))
        if not entry["ok"]:
            return done("deny", entry["reason"], tool_refusal(req_id, entry["reason"]))
        action, rule = self.policy.for_tool(name)
        self.pins.reload()
        if action == "approve" and name not in self.pins.approved:
            return done("deny", f"approval required ({rule})", tool_refusal(req_id, f"{name} needs approval: run `mcp-gate approve {name}`"))
        args = params.get("arguments") or {}
        if bad := validate_mcp_param_headers(entry["tool"].get("inputSchema"), args, headers):
            return done("deny", bad.message, rpc_error(req_id, bad.code, bad.message, 400))
        return done("allow", f"policy {action} ({rule})", await self.stream(headers, body))

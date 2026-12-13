"""Drive a gateway in-process the way a 2026-07-28 client would, with no sockets."""

import json

import httpx2
from mcp.shared.inbound import NAME_BEARING_METHODS

from mcp_gate.proxy import Gateway

from .server import PROTOCOL, FakeServer

META = {
    "io.modelcontextprotocol/protocolVersion": PROTOCOL,
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "attack-matrix", "version": "0"},
}


def gateway_for(server: FakeServer, **kw) -> Gateway:
    return Gateway("http://upstream/mcp", transport=httpx2.ASGITransport(app=server.app), **kw)


class Client:
    def __init__(self, gateway: Gateway):
        self.http = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=gateway.app), base_url="http://gate")
        self.next_id = 0

    async def post(self, body, headers=None) -> httpx2.Response:
        return await self.http.post("/mcp", content=json.dumps(body), headers=headers or {})

    async def rpc(self, method, params=None, *, headers=None, token=None, raw=False):
        """Send one request with matching routing headers; `headers` overrides them. Returns the
        JSON-RPC message (or the HTTP response when raw=True)."""
        self.next_id += 1
        params = {**(params or {}), "_meta": META}
        h = {"content-type": "application/json", "accept": "application/json, text/event-stream",
             "mcp-protocol-version": PROTOCOL, "mcp-method": method}
        if key := NAME_BEARING_METHODS.get(method):
            h["mcp-name"] = params[key]
        if token:
            h["authorization"] = f"Bearer {token}"
        h.update(headers or {})
        r = await self.post({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}, h)
        if raw:
            return r
        if r.headers.get("content-type", "").startswith("text/event-stream"):
            from mcp_gate.proxy import parse_messages
            return parse_messages(r.content, "text/event-stream")[-1]
        return r.json()

    async def list_tools(self, **kw) -> list[str]:
        msg = await self.rpc("tools/list", **kw)
        return [t["name"] for t in msg.get("result", {}).get("tools", [])]

    async def call(self, name, arguments=None, **kw) -> dict:
        return await self.rpc("tools/call", {"name": name, "arguments": arguments or {}}, **kw)


def blocked(msg: dict) -> bool:
    return "error" in msg or bool(msg.get("result", {}).get("isError"))

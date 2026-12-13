"""A minimal 2026-07-28 MCP server for fixtures: just enough protocol to serve chosen descriptors.

Fixtures need exact control (a descriptor that changes on the second listing, poison in a tool's
output, SSE framing), so this is a small Starlette app instead of the SDK's server. The real-SDK
path is covered by tests/test_e2e.py.
"""

import json
from collections.abc import Callable

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

PROTOCOL = "2026-07-28"


class FakeServer:
    def __init__(self, tools: list[dict] | Callable[[int], list[dict]], *, instructions: str | None = None,
                 output: Callable[[str, dict], str] | None = None, prompts: list[dict] | None = None, ttl_ms: int = 0, sse: bool = False, page_size: int = 0):
        self.tools = tools
        self.instructions = instructions
        self.prompts = prompts or []
        self.output = output or (lambda name, args: f"{name} ok")
        self.ttl_ms, self.sse, self.page_size = ttl_ms, sse, page_size
        self.lists = 0  # how many tools/list calls have been served
        self.seen: list[dict] = []  # (method, headers) of every request that reached the server
        self.app = Starlette(routes=[Route("/mcp", self.handle, methods=["POST"])])

    def current_tools(self) -> list[dict]:
        return self.tools(self.lists) if callable(self.tools) else self.tools

    async def handle(self, request: Request) -> Response:
        msg = json.loads(await request.body())
        method, params = msg["method"], msg.get("params") or {}
        self.seen.append({"method": method, "headers": dict(request.headers)})
        if method == "server/discover":
            result = {"supportedVersions": [PROTOCOL], "capabilities": {"tools": {}}, "ttlMs": self.ttl_ms,
                      "cacheScope": "private", "resultType": "complete"}
            if self.instructions:
                result["instructions"] = self.instructions
        elif method == "tools/list":
            tools = self.current_tools()
            self.lists += 1
            start = int(params.get("cursor") or 0)
            end = start + self.page_size if self.page_size else len(tools)
            result = {"tools": tools[start:end], "ttlMs": self.ttl_ms, "cacheScope": "private", "resultType": "complete"}
            if end < len(tools):
                result["nextCursor"] = str(end)
        elif method == "tools/call":
            text = self.output(params["name"], params.get("arguments") or {})
            result = {"content": [{"type": "text", "text": text}], "isError": False, "resultType": "complete"}
        elif method == "prompts/list":
            result = {"prompts": self.prompts, "ttlMs": self.ttl_ms, "cacheScope": "private", "resultType": "complete"}
        else:
            return JSONResponse({"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32601, "message": "not found"}})
        reply = {"jsonrpc": "2.0", "id": msg.get("id"), "result": result}
        if self.sse:
            return Response(f"event: message\ndata: {json.dumps(reply)}\n\n", media_type="text/event-stream")
        return JSONResponse(reply)


def tool(name: str, description: str, properties: dict | None = None, **extra) -> dict:
    schema = {"type": "object", "properties": properties or {}}
    return {"name": name, "description": description, "inputSchema": schema, **extra}

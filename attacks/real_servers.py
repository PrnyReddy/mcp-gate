"""Run the gateway in front of real MCP servers and compare with a direct connection.

scripts/real_servers.sh starts the servers at pinned versions and runs this:

    uv run python -m attacks.real_servers git=http://127.0.0.1:3101/mcp time=http://127.0.0.1:3103/mcp

For each server: the official SDK client connects directly and through a fresh gateway, lists
tools both ways, makes the listed calls, and checks that the gateway hid nothing and changed no result.
With git, a policy that denies the write tools must hide them and refuse a call. With git-old (an
older release of the git server), pins taken on the old release must hold the descriptors the new
release changed, and `approve` must release them. With everything, progress events from a long
call must stream through the gateway as they happen. Exits 1 on any failure.
"""

import asyncio
import json
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from mcp import Client

from mcp_gate.pins import PinStore
from mcp_gate.policy import Policy
from mcp_gate.proxy import Gateway

REPO = str(Path(__file__).resolve().parent.parent)  # the git server is started with -r on this repository

# Calls to make on each server, by tool name. Arguments must be valid for that server.
CALLS = {
    "git": [("git_status", {"repo_path": REPO}), ("git_log", {"repo_path": REPO, "max_count": 2})],
    "time": [("get_current_time", {"timezone": "Asia/Kolkata"})],
    "fetch": [],  # listing only: a call would reach the internet
    "everything": [("echo", {"message": "hello"}), ("get-sum", {"a": 2, "b": 3})],
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(app):
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    return server, f"http://127.0.0.1:{port}/mcp"


def text(result):
    return [getattr(c, "text", None) for c in result.content]


async def session(url, calls):
    async with Client(url) as c:
        tools = (await c.list_tools()).tools
        results = {}
        for name, args in calls:
            r = await c.call_tool(name, args)
            results[name] = (r.is_error, text(r))
        return c.protocol_version, [t.name for t in tools], results


def check(label, upstream, work: Path):
    audit = work / f"{label}.jsonl"
    gw = Gateway(upstream, pins=PinStore(work / f"{label}-pins.json"), audit_path=str(audit))
    server, gw_url = serve(gw.app)
    calls = CALLS.get(label, [])
    direct = asyncio.run(session(upstream, calls))
    gated = asyncio.run(session(gw_url, calls))
    server.should_exit = True
    log = [json.loads(line) for line in audit.read_text().splitlines()] if audit.exists() else []
    hidden = sorted(set(direct[1]) - set(gated[1]))
    problems = []
    if gated[0] != "2026-07-28":
        problems.append(f"protocol {gated[0]}")
    if hidden:
        problems.append(f"hidden tools {hidden}: " + "; ".join(e["reason"] for e in log if e.get("event") == "tool-review"))
    for name in direct[2]:
        # Timestamps differ between two calls to a clock; compare everything else.
        if label != "time" and direct[2][name] != gated[2][name]:
            problems.append(f"{name} result differs")
        if gated[2][name][0]:
            problems.append(f"{name} failed through gateway: {gated[2][name][1]}")
    denies = [e for e in log if e.get("decision") == "deny"]
    print(f"{label:11} {gated[0]}  tools {len(gated[1])}/{len(direct[1])}  calls {len(calls)}  "
          f"audit lines {len(log)}  denies {len(denies)}  {'OK' if not problems else 'FAIL: ' + '; '.join(problems)}")
    return not problems


WRITE_TOOLS = ["git_commit", "git_add", "git_reset", "git_create_branch", "git_checkout", "git_merge"]


def check_policy(upstream):
    gw = Gateway(upstream, policy=Policy(tools={t: "deny" for t in WRITE_TOOLS}))
    server, url = serve(gw.app)

    async def go():
        async with Client(url) as c:
            names = [t.name for t in (await c.list_tools()).tools]
            r = await c.call_tool("git_reset", {"repo_path": REPO})
            return names, r
    names, refused = asyncio.run(go())
    server.should_exit = True
    leaked = sorted(set(WRITE_TOOLS) & set(names))
    ok = not leaked and refused.is_error and "Blocked by mcp-gate" in refused.content[0].text
    print(f"{'git policy':11} write tools hidden {len(WRITE_TOOLS) - len(leaked)}/{len(WRITE_TOOLS)}, "
          f"git_reset call refused: {refused.is_error}  {'OK' if ok else 'FAIL'}")
    return ok


def check_upgrade(old, new, work: Path):
    pins = work / "upgrade-pins.json"

    def listed(url_up):
        gw = Gateway(url_up, pins=PinStore(pins))
        server, url = serve(gw.app)
        names = asyncio.run(session(url, []))[1]
        server.should_exit = True
        return names
    before = listed(old)
    after = listed(new)
    held = sorted(PinStore(pins).pending)
    for name in held:
        PinStore(pins).approve(name)
    approved = listed(new)
    ok = bool(held) and len(approved) == len(asyncio.run(session(new, []))[1])
    print(f"{'git upgrade':11} pinned {len(before)} on the old release; new release shows {len(after)}, "
          f"holds {len(held)} changed {held}; after approve {len(approved)}  {'OK' if ok else 'FAIL'}")
    return ok


def check_progress(upstream):
    """A tool that reports progress answers as an SSE stream; each event must arrive while the call runs."""
    gw = Gateway(upstream)
    server, url = serve(gw.app)

    async def go():
        async with Client(url) as c:
            await c.list_tools()
            t0, seen = time.monotonic(), []

            async def on_progress(progress, total, message):
                seen.append(round(time.monotonic() - t0, 2))
            r = await c.call_tool("trigger-long-running-operation", {"duration": 2, "steps": 4}, progress_callback=on_progress)
            return seen, round(time.monotonic() - t0, 2), r.is_error
    seen, total, err = asyncio.run(go())
    server.should_exit = True
    ok = len(seen) == 4 and not err and seen[0] < total - 1  # first event well before the end: streamed, not buffered
    print(f"{'progress':11} events at {seen}s, call done at {total}s  {'OK' if ok else 'FAIL'}")
    return ok


def main():
    targets = dict(arg.split("=", 1) for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory() as tmp:
        ok = [check(label, url, Path(tmp)) for label, url in targets.items() if label != "git-old"]
        if "everything" in targets:
            ok.append(check_progress(targets["everything"]))
        if "git" in targets:
            ok.append(check_policy(targets["git"]))
        if "git-old" in targets and "git" in targets:
            ok.append(check_upgrade(targets["git-old"], targets["git"], Path(tmp)))
    sys.exit(0 if all(ok) else 1)


if __name__ == "__main__":
    main()

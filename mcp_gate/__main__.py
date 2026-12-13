"""mcp-gate command line: serve, approve, scan."""

import argparse
import json
import os
import sys

from .pins import PinStore


def main(argv=None):
    p = argparse.ArgumentParser(prog="mcp-gate")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the gateway in front of one upstream MCP server")
    s.add_argument("--upstream", required=True, help="upstream Streamable HTTP URL, e.g. http://127.0.0.1:9000/mcp")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8808)
    s.add_argument("--policy", help="YAML policy file")
    s.add_argument("--state", default="mcp-gate-pins.json", help="pin and approval state file")
    s.add_argument("--audit", default="mcp-gate-audit.jsonl", help="JSONL audit log")

    a = sub.add_parser("approve", help="trust a tool's current descriptor and allow approve-policy calls")
    a.add_argument("tool")
    a.add_argument("--state", default="mcp-gate-pins.json")

    sc = sub.add_parser("scan", help="scan a tools/list result (JSON file, or - for stdin) and print findings")
    sc.add_argument("file")

    sub.add_parser("matrix", help="run the attack matrix and write results/matrix.json")

    args = p.parse_args(argv)
    if args.cmd == "serve":
        import uvicorn

        from .auth import AuthConfig
        from .policy import Policy
        from .proxy import Gateway

        auth = None
        if key := os.environ.get("MCP_GATE_AUTH_KEY"):
            auth = AuthConfig(audience=os.environ.get("MCP_GATE_AUDIENCE", f"http://{args.host}:{args.port}/mcp"),
                              key=open(key[1:]).read() if key.startswith("@") else key,
                              algorithm=os.environ.get("MCP_GATE_AUTH_ALG", "RS256"),
                              issuer=os.environ.get("MCP_GATE_ISSUER"))
        else:
            print("mcp-gate: MCP_GATE_AUTH_KEY not set, the gateway accepts unauthenticated clients", file=sys.stderr)
        upstream_headers = {}
        if tok := os.environ.get("MCP_GATE_UPSTREAM_TOKEN"):
            upstream_headers["authorization"] = f"Bearer {tok}"
        gw = Gateway(args.upstream, policy=Policy.load(args.policy), pins=PinStore(args.state), auth=auth,
                     audit_path=args.audit, upstream_headers=upstream_headers)
        uvicorn.run(gw.app, host=args.host, port=args.port, log_level="warning")
    elif args.cmd == "approve":
        if not PinStore(args.state).approve(args.tool):
            sys.exit(f"mcp-gate: {args.tool} has no pending or pinned descriptor in {args.state}")
        print(f"approved {args.tool}")
    elif args.cmd == "scan":
        from .scanner import scan_tool

        data = json.load(sys.stdin if args.file == "-" else open(args.file))
        tools = data.get("result", data).get("tools", []) if isinstance(data, dict) else data
        bad = 0
        for t in tools:
            found = scan_tool(t)
            verdict = "BLOCK" if any(f.severity == "block" for f in found) else ("warn" if found else "ok")
            bad += verdict == "BLOCK"
            print(f"{verdict:5}  {t.get('name')}")
            for f in found:
                print(f"       {f.rule} at {f.where}: {f.excerpt!r}")
        sys.exit(1 if bad else 0)
    elif args.cmd == "matrix":
        from attacks.matrix import main as matrix

        matrix()


if __name__ == "__main__":
    main()

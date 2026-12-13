#!/usr/bin/env bash
# Start the official MCP reference servers at pinned versions over Streamable HTTP, run
# attacks/real_servers.py against them through the gateway, then stop them.
# Needs uv and Node.js (npx). Downloads the servers from PyPI and npm on first run.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO="$PWD"
LOGS="$(mktemp -d)"
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

start() { # name port command...
  local name=$1 port=$2; shift 2
  PORT=$port HOST=127.0.0.1 "$@" >"$LOGS/$name.log" 2>&1 &
  pids+=($!)
}
start git        3101 uvx mcp-server-git@2026.12.11 -r "$REPO" --transport streamable-http
start git-old    3105 uvx mcp-server-git@2026.12.5 -r "$REPO" --transport streamable-http
start fetch      3102 uvx mcp-server-fetch@2026.12.11 --transport streamable-http --allowed-hosts example.com
start time       3103 uvx mcp-server-time@2026.12.5 --transport streamable-http
start everything 3104 npx -y @modelcontextprotocol/server-everything@2.4.1 streamableHttp

for port in 3101 3102 3103 3104 3105; do
  for _ in $(seq 120); do (echo > "/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 1; done
  (echo > "/dev/tcp/127.0.0.1/$port") 2>/dev/null || { echo "port $port never opened"; tail -n 20 "$LOGS"/*.log; exit 1; }
done

uv run python -m attacks.real_servers \
  git=http://127.0.0.1:3101/mcp git-old=http://127.0.0.1:3105/mcp fetch=http://127.0.0.1:3102/mcp \
  time=http://127.0.0.1:3103/mcp everything=http://127.0.0.1:3104/mcp

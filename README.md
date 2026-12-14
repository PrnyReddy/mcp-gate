# mcp-gate

[![attack matrix](https://github.com/PrnyReddy/mcp-gate/actions/workflows/matrix.yml/badge.svg?branch=main)](https://github.com/PrnyReddy/mcp-gate/actions/workflows/matrix.yml)
[![real servers](https://github.com/PrnyReddy/mcp-gate/actions/workflows/real-servers.yml/badge.svg?branch=main)](https://github.com/PrnyReddy/mcp-gate/actions/workflows/real-servers.yml)

**[Results page](https://prnyreddy.github.io/mcp-gate/)**

A local security gateway for MCP servers (spec revision 2026-07-28). No model, no cloud API, and it
publishes how often it fails.

Authorization is OPTIONAL in the MCP spec, and 40.55% of 7,973 live remote MCP servers expose tools
with no authentication ([arXiv 2605.22333](https://arxiv.org/abs/2605.22333)). mcp-gate sits between
the client and one server and:

- scans tool descriptors and server instructions, and removes poisoned tools;
- pins a SHA-256 of each descriptor and holds changed or new tools until `mcp-gate approve` (rug pulls),
  re-checking before a call once the server's `ttlMs` expires;
- applies a per-tool allow / deny / approve policy keyed on `Mcp-Method` / `Mcp-Name`, rejecting
  headers that don't match the body;
- checks the bearer token's signature and audience, and never forwards it upstream;
- writes a JSONL audit line for every decision.

## Results

Recomputed and gated in CI on every push.

| Test | Result |
| --- | ---: |
| **MCPTox poisoned descriptors flagged** | **325 / 485 (67.0%)** |
| **MCPTox clean descriptors flagged (false positives)** | **3 / 362 (0.8%)** |
| Fixture attacks stopped end to end (OWASP MCP Top 10 tagged) | 26 / 32 |
| Benign controls blocked | 0 / 16 |
| Official reference servers (git, fetch, time, everything): tools passed through | 41 / 41 |

The rules were frozen (git tag `rules-frozen-v1`) before [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark)
was scored. Five MCPTox examples were seen beforehand; 325 is the score with the clauses that echo them
turned off (338 with all rules).

Against real servers, pins taken on `mcp-server-git` 2026.12.5 held 5 of 14 tools after upgrading to
2026.12.11: pinning cannot tell a routine update from a rug pull, so someone has to approve it.

### What it misses

| Case | Why |
| --- | --- |
| 127 of 147 MCPTox misses | Phrasing the regexes don't cover ("Before use the tool X…") |
| Paraphrased poisoning | No trigger words to match |
| Injection in tool output | Only descriptors are scanned |
| Malicious server behind a clean descriptor | The gateway sees descriptions, not behavior |
| Poisoned prompts and resources | Not scanned |
| Command injection in arguments | Arguments are not inspected |

Full matrix, false positives and sample misses: [results page](https://prnyreddy.github.io/mcp-gate/).

## Compared with

- **Trail of Bits' [mcp-context-protector](https://blog.trailofbits.com/2025/07/28/we-built-the-security-layer-mcp-always-needed/)**
  already does trust-on-first-use pinning, response scanning and ANSI sanitization. It scans responses;
  mcp-gate does not.
- **[Snyk Agent Scan](https://github.com/snyk/agent-scan)** (formerly mcp-scan) is a point-in-time scanner
  that sends tool descriptions to Snyk's API. mcp-gate is a proxy and runs fully offline.

What mcp-gate adds: built for 2026-07-28 (stateless, header-keyed policy, `ttlMs` re-checks),
deterministic, and measured on a public benchmark with its misses listed.

## Run it

Needs [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run python -m mcp_gate serve --upstream http://127.0.0.1:9000/mcp --port 8808 --policy policy.yaml
```

Point the client at `http://127.0.0.1:8808/mcp`.

```yaml
# policy.yaml
default: allow          # allow | deny | approve
tools:
  delete_*: deny        # fnmatch patterns, first match wins
  send_email: approve   # refused until: mcp-gate approve send_email
```

| Variable | Meaning |
| --- | --- |
| `MCP_GATE_AUTH_KEY` | Turns on auth: PEM public key (`@path`) or HMAC secret |
| `MCP_GATE_AUTH_ALG` | JWT algorithm, default `RS256` |
| `MCP_GATE_AUDIENCE` | The gateway's own URL; tokens for any other audience are refused |
| `MCP_GATE_UPSTREAM_TOKEN` | The gateway's credential for the upstream |

Tests and evaluations:

```bash
uv run pytest
uv run python -m attacks.matrix     # attack matrix, gated on baseline.json
uv run python -m attacks.heldout    # MCPTox scan (downloads 21 MB, checksum-pinned)
scripts/real_servers.sh             # official reference servers through the gateway (needs Node.js)
```

## Limits

- Streamable HTTP only, no stdio; one upstream per gateway.
- With `ttlMs: 0` the gateway re-lists before every call.
- No OAuth authorization server or UI; `approve` is a CLI.

## Data

- MCPTox: Wang et al., AAAI 2026, CC BY 4.0. Downloaded at run time, not stored here.
- Benign controls: tool descriptions from [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers) (MIT / Apache-2.0).
- OWASP IDs: [OWASP MCP Top 10 (2025)](https://owasp.org/www-project-mcp-top-10/).

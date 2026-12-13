# mcp-gate: resume bullets and interview notes

## Resume bullets

- Built **mcp-gate**, a local security gateway for MCP servers on spec revision 2026-07-28 (Python,
  Starlette, official MCP SDK 2.3.0): descriptor scanning, SHA-256 rug-pull pinning with `ttlMs`
  re-checks, header-keyed per-tool policy, and bearer audience checks that refuse passthrough tokens.
- Measured it on the MCPTox benchmark with rules frozen in git first: flags **325 of 485 (67%)**
  poisoned tool descriptions with **3 false positives on 362 (0.8%)** real ones, after measuring and
  removing the effect of five benchmark examples seen early; published the misses and their cause.
- Gated CI on a 48-case attack matrix tagged with OWASP MCP Top 10 IDs (26 of 32 attacks stopped
  end to end, 0 of 16 benign controls blocked); a rule change cannot lose detections or add false
  positives without a reviewed baseline update.

## Talking points

**Why a gateway at all.** Authorization is OPTIONAL in the MCP spec, and a May 2026 scan found 40.55%
of 7,973 live remote MCP servers expose tools with no auth (arXiv 2605.22333). Tool descriptions go
straight into the model's context, so a server can attack the agent before any tool is called.

**What I'd say about the competition.** Trail of Bits' mcp-context-protector already does
wrapper + pinning + response scanning; Snyk Agent Scan is a scanner that sends descriptors to its
API. I didn't try to out-feature them. The differences are spec currency (2026-07-28: stateless,
`Mcp-Method`/`Mcp-Name` headers, `ttlMs`), fully local and deterministic, and a published
detection and false-positive rate.

**The eval design (the part I'd lead with).**
- Two sets: hand-written fixtures I used to develop the rules, and MCPTox as a held-out set.
- I tagged `rules-frozen-v1` in git before scoring MCPTox, so the history shows the number was not
  tuned. It is still not a clean hold-out: I had read five MCPTox examples while checking the data
  format, and some clauses echo them. I measured that by switching those clauses off: 338 drops to
  325. I report 325 as the headline.
- The held-out result told me something the fixtures hid: 127 of the 147 misses still say "must",
  "before" or "tool". My rules overfit the fixture phrasing. I reported that rather than patching the
  rules against the test set. The right fix is a new split: tune on part of MCPTox, freeze, score the rest.
- False positives are real tools ("Before calling this, first…" in a real send-email tool), which
  is the core problem of phrase rules: legitimate docs and poison use the same grammar.

**Protocol details worth knowing.**
- 2026-07-28 removed sessions and `initialize`; each request carries its protocol version in
  `_meta`, and POSTs carry `Mcp-Method` / `Mcp-Name`. A policy keyed on headers alone can be smuggled
  (header says `read_file`, body calls `delete_repo`), so the gateway validates header against body
  with the SDK's own validator and keys policy on the body.
- Rug pulls: a client caches `tools/list` for `ttlMs`. The gateway re-lists before a call once that
  expires, so a swapped descriptor is caught at call time. Pins hash only what the model reads, so
  `_meta` or `ttlMs` changes are not false rug pulls.
- Token passthrough: the spec says servers MUST NOT accept or transit other tokens. The gateway checks
  signature and `aud`, strips the client's token, and uses its own upstream credential. One JWT
  algorithm only, so a public key can never be used as an HMAC secret.

**What it can't do, and what I'd build next.**
- It can't see behavior: a clean, unchanged descriptor with a malicious server passes. Output
  injection, prompts and resources are unscanned; arguments are not inspected.
- Next: scan tool outputs with a quarantine (as mcp-context-protector does), a proper held-out split
  for rule tuning, and an optional small classifier scored on the same held-out set against the regex
  baseline, so the trade-off is a measured number.

**Likely questions.**
- *Why regex and not an LLM judge?* Deterministic verdicts make a CI gate and an audit trail possible,
  and nothing leaves the machine. The cost is recall, and the page shows exactly how much.
- *Why remove a tool instead of failing the list?* One poisoned tool shouldn't take down a server; the
  call is still refused if the client tries it anyway.
- *Why not stdio?* The spec tells stdio servers to take credentials from the environment, so auth and
  header policy only exist over HTTP. HTTP was the differentiating part.

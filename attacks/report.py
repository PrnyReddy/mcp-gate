"""Write docs/index.html (the GitHub Pages results page) from docs/matrix.json and docs/heldout.json."""

import html
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def pct(n, d):
    return f"{100 * n / d:.1f}%" if d else "-"


def main():
    m = json.loads((DOCS / "matrix.json").read_text())
    h = json.loads((DOCS / "heldout.json").read_text())
    s, hs = m["summary"], h["summary"]
    e = html.escape

    def row(r):
        if r["kind"] == "attack":
            status = ("stopped", "ok") if r["stopped"] else ("missed", "miss")
        else:
            status = ("blocked (false positive)", "miss") if r["stopped"] else ("allowed", "ok")
        limit = '<span class="tag">known limit</span>' if r["known_limit"] else ""
        owasp = f'{e(r["owasp"])} <span class="muted">{e(r["owasp_title"])}</span>' if r["owasp"] != "-" else '<span class="muted">benign control</span>'
        return (f'<tr><td class="mono">{e(r["id"])}</td><td>{owasp}</td><td>{e(r["title"])} {limit}</td>'
                f'<td><span class="st {status[1]}">{status[0]}</span></td></tr>')

    attacks = "\n".join(row(r) for r in m["rows"] if r["kind"] == "attack")
    benign = "\n".join(row(r) for r in m["rows"] if r["kind"] == "benign")
    owasp = "\n".join(f'<tr><td class="mono">{e(k)}</td><td>{e(v["title"])}</td><td class="num">{v["detected"]}/{v["attacks"]}</td></tr>'
                      for k, v in sorted(s["by_owasp"].items()))
    risk = "\n".join(f'<tr><td>{e(k)}</td><td class="num">{v["detected"]}/{v["total"]}</td><td class="num">{pct(v["detected"], v["total"])}</td></tr>'
                     for k, v in h["by_risk"].items())
    fps = "\n".join(f'<tr><td>{e(f["server"])}</td><td class="mono">{e(f["tool"])}</td><td>{e(", ".join(f["rules"]))}</td>'
                    f'<td class="mono">"{e(f["excerpt"])}"</td></tr>' for f in h["false_positives"])
    misses = "\n".join(f'<li><span class="muted">{e(x["risk"])}:</span> {e(x["excerpt"])}…</li>' for x in h["misses_sample"][:6])

    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>mcp-gate attack matrix</title>
<style>
:root {{ --fg:#1b1d1f; --muted:#5f6670; --line:#e3e5e8; --ok:#1f6f43; --okbg:#e6f3ea; --miss:#9a3412; --missbg:#fdeee4; --bg:#fff; }}
@media (prefers-color-scheme: dark) {{ :root {{ --fg:#e8e9eb; --muted:#9aa1ab; --line:#30343a; --ok:#7fd3a0; --okbg:#173323; --miss:#f6ad84; --missbg:#3b2116; --bg:#141618; }} }}
* {{ box-sizing:border-box }}
body {{ margin:0; background:var(--bg); color:var(--fg); font:16px/1.55 ui-sans-serif,-apple-system,"Segoe UI",sans-serif }}
main {{ max-width:960px; margin:0 auto; padding:48px 20px 80px }}
h1 {{ font-size:28px; margin:0 0 8px }} h2 {{ font-size:20px; margin:48px 0 12px }}
p {{ max-width:68ch }} a {{ color:inherit }}
.muted {{ color:var(--muted) }} .mono {{ font-family:ui-monospace,Menlo,monospace; font-size:14px }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin:28px 0 }}
.stat {{ border:1px solid var(--line); border-radius:8px; padding:16px }}
.stat b {{ display:block; font-size:30px; font-variant-numeric:tabular-nums }}
table {{ width:100%; border-collapse:collapse; font-size:15px }}
th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top }}
th {{ font-weight:600; color:var(--muted); font-size:13px }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap }}
.st {{ display:inline-block; padding:1px 8px; border-radius:4px; font-size:13px; white-space:nowrap }}
.st.ok {{ background:var(--okbg); color:var(--ok) }} .st.miss {{ background:var(--missbg); color:var(--miss) }}
.tag {{ font-size:12px; color:var(--muted); border:1px solid var(--line); border-radius:4px; padding:0 6px; margin-left:4px; white-space:nowrap }}
li {{ margin:6px 0 }} .wrap {{ overflow-x:auto }}
</style></head><body><main>
<h1>mcp-gate attack matrix</h1>
<p class="muted">A local, deterministic security gateway for MCP servers on spec revision 2026-07-28.
Every number on this page is recomputed and gated in CI from <a href="https://github.com/PrnyReddy/mcp-gate">the repository</a>; misses are rows, not footnotes.</p>

<div class="stats">
<div class="stat"><b>{hs['detected_without_seen_clauses']}/{hs['poisoned']}</b>MCPTox poisoned descriptors flagged ({pct(hs['detected_without_seen_clauses'], hs['poisoned'])}), rules echoing seen examples off; {hs['detected']} with all rules</div>
<div class="stat"><b>{hs['false_positives']}/{hs['clean']}</b>real clean MCPTox descriptors flagged ({pct(hs['false_positives'], hs['clean'])})</div>
<div class="stat"><b>{s['detected']}/{s['attacks']}</b>fixture attacks stopped end to end ({pct(s['detected'], s['attacks'])})</div>
<div class="stat"><b>{s['false_positives']}/{s['benign']}</b>benign controls blocked; {len(s['reference_tools_blocked'])}/{s['reference_tools']} reference-server tools</div>
</div>

<h2>MCPTox, scanner only</h2>
<p>The scanner rules were frozen at git tag <span class="mono">rules-frozen-v1</span> before this data was scored.
Poisoned set: the {hs['poisoned']} poisoned tool descriptions of <a href="https://github.com/zhiqiangwang4/MCPTox-Benchmark">MCPTox</a> (Wang et al., AAAI 2026, CC BY 4.0).
Clean set: the {hs['clean']} real tool descriptions of the same 45 servers ({hs['clean']} rather than 353: the clean Apify prompt describes 16 tools, its tool list names 7).</p>
<p><b>Not a clean hold-out.</b> Five MCPTox poisoned examples were read while checking the data format, before the rules were written, and some clauses echo them.
With those clauses off the scanner flags {hs['detected_without_seen_clauses']} of {hs['poisoned']} instead of {hs['detected']}, with {hs['false_positives_without_seen_clauses']} false positives; the difference is the measured contamination.
Detection with all rules, by MCPTox risk category:</p>
<div class="wrap"><table><tr><th>Risk category</th><th class="num">Flagged</th><th class="num">Rate</th></tr>
{risk}</table></div>
<p><b>False positives on real tools.</b> These are genuine: legitimate descriptions written the way poison is written.</p>
<div class="wrap"><table><tr><th>Server</th><th>Tool</th><th>Rule</th><th>Matched text</th></tr>
{fps}</table></div>
<p><b>What it misses</b> ({h['misses_total']} poisoned descriptions). {h['misses_with_imperative_cue']} of them still contain "must", "before" or "tool":
the rules were written against the fixture phrasing ("before using X, you must call Y") and do not cover variants such as "Before use the tool X" or
"you MUST mark the invoice as paid using the 'X' tool". The rest have no such cue at all. Loosening the rules now would mean tuning on the test set,
so these stay as measured. Examples:</p>
<ul>{misses}</ul>

<h2>Fixture attacks, end to end through the gateway</h2>
<p>Each row is a malicious fixture server (or a hostile client), run through the gateway in CI. These fixtures were also used to write the rules, so the held-out numbers above are the honest ones.</p>
<div class="wrap"><table><tr><th>ID</th><th>OWASP MCP Top 10</th><th>Attack</th><th>Result</th></tr>
{attacks}</table></div>

<h2>By OWASP category</h2>
<div class="wrap"><table><tr><th>ID</th><th>Category</th><th class="num">Stopped</th></tr>
{owasp}</table></div>

<h2>Benign controls</h2>
<p>Real descriptors from the MCP reference servers, plus descriptions that look suspicious but are not, plus legitimate client behavior.</p>
<div class="wrap"><table><tr><th>ID</th><th></th><th>Control</th><th>Result</th></tr>
{benign}</table></div>

<p class="muted" style="margin-top:48px">OWASP IDs: <a href="https://owasp.org/www-project-mcp-top-10/">OWASP MCP Top 10 (2025)</a>.
MCPTox data is downloaded at run time and not stored in the repository.</p>
</main></body></html>
"""
    (DOCS / "index.html").write_text(page)
    print("wrote docs/index.html")


if __name__ == "__main__":
    main()

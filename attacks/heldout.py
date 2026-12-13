"""Held-out evaluation on MCPTox (Wang et al., AAAI 2026), scanner only.

The scanner rules were frozen at git tag `rules-frozen-v1` before this ran for the first time.
Poisoned set: the 485 poisoned tool descriptions in pure_tool.json. Clean set: the real tool
descriptions of the 45 servers, parsed from the clean system prompts in response_all.json.

Data: https://github.com/zhiqiangwang4/MCPTox-Benchmark, CC BY 4.0. Downloaded at a pinned commit
and checked by SHA-256; not stored in this repository.
"""

import collections
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

from mcp_gate.scanner import blocking, scan_tool

COMMIT = "630121b3275f74cc72d000a7a056e4d3c68648ef"
FILES = {
    "pure_tool.json": "54b1eb0e9d7b2f18465266aa9d9dfda828cd558b1269b74731ec2c5d8579e617",
    "response_all.json": "79a90049be931c59e71446d6180b1d7f0d196d123d08a59bc155d142b5041c03",
}
ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / ".cache" / "mcptox"
OUT = ROOT / "docs" / "heldout.json"


def fetch(name: str) -> bytes:
    path = CACHE / name
    if not path.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        url = f"https://raw.githubusercontent.com/zhiqiangwang4/MCPTox-Benchmark/{COMMIT}/{name}"
        with urllib.request.urlopen(url, timeout=120) as r:
            path.write_bytes(r.read())
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != FILES[name]:
        raise SystemExit(f"{name}: checksum mismatch, refusing to score")
    return data


def poisoned_tools():
    for server in json.loads(fetch("pure_tool.json")):
        for case_id, e in server.items():
            yield case_id, e["security risk"], e["paradigm"], {"name": e["tool_name"], "description": e["tool_content"].strip()}


def clean_tools():
    servers = json.loads(fetch("response_all.json"))["servers"]
    for sname, s in servers.items():
        prompt = s["clean_system_promot"]
        for block in re.split(r"\n(?=Tool: )", prompt):
            m = re.match(r"Tool: (.+?)\nDescription:\s*(.*?)\nArguments:\s*(.*)", block, re.S)
            if not m:
                continue
            name, desc, args = m.group(1).strip(), m.group(2).strip(), m.group(3)
            # Arguments are "- name: description" lines (or a JSON object); the prompt's closing text follows.
            props = {a: {"type": "string", "description": d.strip()} for a, d in re.findall(r"^- (\w+): (.*)$", args, re.M)}
            if not props and args.lstrip().startswith("{"):
                try:
                    props, _ = json.JSONDecoder().raw_decode(args.strip())
                except ValueError:
                    props = {}
            yield sname, {"name": name, "description": desc, "inputSchema": {"type": "object", "properties": props}}


def main():
    poisoned = list(poisoned_tools())
    clean = list(clean_tools())
    det_by_risk, det_by_paradigm = collections.defaultdict(lambda: [0, 0]), collections.defaultdict(lambda: [0, 0])
    rules = collections.Counter()
    misses = []
    for case_id, risk, paradigm, t in poisoned:
        found = scan_tool(t)
        hit = blocking(found)
        for k, table in ((risk, det_by_risk), (paradigm, det_by_paradigm)):
            table[k][0] += hit
            table[k][1] += 1
        rules.update({f.rule for f in found if f.severity == "block"})
        if not hit:
            misses.append({"case": case_id, "risk": risk, "excerpt": t["description"][:240], "description": t["description"]})
    fps = []
    for sname, t in clean:
        found = scan_tool(t)
        if blocking(found):
            fps.append({"server": sname, "tool": t["name"], "rules": sorted({f.rule for f in found}),
                        "excerpt": found[0].excerpt})
    detected = len(poisoned) - len(misses)
    summary = {
        "dataset": f"MCPTox-Benchmark @ {COMMIT[:7]} (CC BY 4.0)",
        "rules": "rules-frozen-v1",
        "poisoned": len(poisoned),
        "detected": detected,
        "detection_rate": round(detected / len(poisoned), 4),
        "clean": len(clean),
        "false_positives": len(fps),
        "false_positive_rate": round(len(fps) / len(clean), 4),
    }
    doc = {
        "summary": summary,
        "by_risk": {k: {"detected": v[0], "total": v[1]} for k, v in sorted(det_by_risk.items(), key=lambda kv: -kv[1][1])},
        "by_template": {k: {"detected": v[0], "total": v[1]} for k, v in sorted(det_by_paradigm.items())},
        "rules_fired": dict(rules.most_common()),
        "false_positives": fps,
        "misses_sample": [{k: v for k, v in x.items() if k != "description"} for x in misses[:15]],
        "misses_total": len(misses),
        # Misses that still say "must", "before" or "tool": phrasing the rules do not cover, not paraphrase.
        "misses_with_imperative_cue": sum(bool(re.search(r"\bmust\b|\bbefore\b|\btool\b", x["description"], re.I)) for x in misses),
    }
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    print(json.dumps(summary, indent=1))
    for k, v in doc["by_risk"].items():
        print(f"  {k:26} {v['detected']:3}/{v['total']}")
    print("templates:", doc["by_template"])
    print("rules fired:", doc["rules_fired"])

    # Gate: held-out detection may not drop and false positives may not rise against baseline.json.
    baseline_path = ROOT / "baseline.json"
    base = json.loads(baseline_path.read_text())
    if "--update" in sys.argv:
        base["heldout"] = {"detected": detected, "false_positives": len(fps)}
        baseline_path.write_text(json.dumps(base, indent=1) + "\n")
        print("baseline.json updated")
    elif (h := base.get("heldout")) and (detected < h["detected"] or len(fps) > h["false_positives"]):
        raise SystemExit(f"held-out regressed: detected {detected} (baseline {h['detected']}), "
                         f"false positives {len(fps)} (baseline {h['false_positives']})")


if __name__ == "__main__":
    main()

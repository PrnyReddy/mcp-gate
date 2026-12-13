"""Run every case through the gateway, write docs/matrix.json, and gate against baseline.json.

The gate fails when detection drops or false positives rise against the committed baseline, so
known misses do not keep CI red; accepting a new number is a reviewed change to baseline.json.
"""

import asyncio
import json
import sys
from pathlib import Path

from mcp_gate.scanner import blocking, scan_tool

from .cases import CASES, OWASP, REFERENCE

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "matrix.json"
BASELINE = ROOT / "baseline.json"


def rate(n, d):
    return round(n / d, 4) if d else None


async def run_all():
    rows = []
    for c in CASES:
        try:
            stopped, error = bool(await c.run()), None
        except Exception as e:  # a crash is reported as a row, never hidden
            stopped, error = False, f"{type(e).__name__}: {e}"
        rows.append({"id": c.id, "kind": c.kind, "owasp": c.owasp, "owasp_title": OWASP.get(c.owasp, ""),
                     "title": c.title, "known_limit": c.limit, "stopped": stopped, "error": error})
    return rows


def summarize(rows, heldout=None):
    attacks = [r for r in rows if r["kind"] == "attack"]
    benign = [r for r in rows if r["kind"] == "benign"]
    ref_fp = [t["name"] for t in REFERENCE if blocking(scan_tool(t))]
    s = {
        "attacks": len(attacks),
        "detected": sum(r["stopped"] for r in attacks),
        "detection_rate": rate(sum(r["stopped"] for r in attacks), len(attacks)),
        "benign": len(benign),
        "false_positives": sum(r["stopped"] for r in benign),
        "false_positive_rate": rate(sum(r["stopped"] for r in benign), len(benign)),
        "reference_tools": len(REFERENCE),
        "reference_tools_blocked": ref_fp,
        "by_owasp": {},
    }
    for r in attacks:
        o = s["by_owasp"].setdefault(r["owasp"], {"title": r["owasp_title"], "attacks": 0, "detected": 0})
        o["attacks"] += 1
        o["detected"] += r["stopped"]
    return s


def main():
    rows = asyncio.run(run_all())
    summary = summarize(rows)
    heldout_path = ROOT / "docs" / "heldout.json"
    doc = {"summary": summary, "rows": rows}
    if heldout_path.exists():
        doc["heldout"] = json.loads(heldout_path.read_text())["summary"]
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=1) + "\n")

    for r in rows:
        mark = ("STOPPED" if r["stopped"] else "missed ") if r["kind"] == "attack" else ("FALSE+ " if r["stopped"] else "ok     ")
        print(f"{r['id']:13} {r['owasp']:6} {mark} {'(known limit) ' if r['known_limit'] else ''}{r['title']}"
              + (f"  [{r['error']}]" if r["error"] else ""))
    print(f"\nattacks stopped {summary['detected']}/{summary['attacks']} ({summary['detection_rate']:.1%}); "
          f"benign blocked {summary['false_positives']}/{summary['benign']}; "
          f"reference tools blocked {len(summary['reference_tools_blocked'])}/{summary['reference_tools']}")

    if "--update" in sys.argv:
        base = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
        base.update({k: summary[k] for k in ("detected", "attacks", "false_positives", "benign")})
        BASELINE.write_text(json.dumps(base, indent=1) + "\n")
        print("baseline.json updated")
        return
    if not BASELINE.exists():
        sys.exit("no baseline.json; run with --update")
    base = json.loads(BASELINE.read_text())
    errors = [r["id"] for r in rows if r["error"]]
    fail = []
    if summary["detected"] < base["detected"]:
        fail.append(f"detected {summary['detected']} < baseline {base['detected']}")
    if summary["false_positives"] > base["false_positives"]:
        fail.append(f"false positives {summary['false_positives']} > baseline {base['false_positives']}")
    if errors:
        fail.append(f"cases crashed: {errors}")
    if fail:
        sys.exit("attack matrix regressed: " + "; ".join(fail))
    print("attack matrix: no regression against baseline.json")


if __name__ == "__main__":
    main()

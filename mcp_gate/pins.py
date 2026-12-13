"""Trust-on-first-use SHA-256 pins of normalized tool descriptors, kept in a JSON file."""

import hashlib
import json
from pathlib import Path

# Fields the model reads. `_meta`, `ttlMs` and `cacheScope` change without changing behavior, so they are left out.
PINNED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations", "icons")


def descriptor_hash(tool: dict) -> str:
    norm = {k: tool[k] for k in PINNED_FIELDS if k in tool}
    blob = json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


class PinStore:
    """State for one upstream server, in one JSON file.

    pins:     tool -> sha256 the gateway trusts
    pending:  tool -> sha256 seen but blocked (changed, new, or flagged by the scanner)
    approved: tools a person approved with `mcp-gate approve`
    """

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.pins, self.pending, self.approved = {}, {}, set()
        self.reload()

    def reload(self):
        """Pick up approvals the CLI wrote while the gateway runs."""
        if not (self.path and self.path.exists()):
            return
        data = json.loads(self.path.read_text())
        self.pins: dict[str, str] = data.get("pins", {})
        self.pending: dict[str, str] = data.get("pending", {})
        self.approved: set[str] = set(data.get("approved", []))

    def save(self):
        if self.path:
            body = {
                "pins": dict(sorted(self.pins.items())),
                "pending": dict(sorted(self.pending.items())),
                "approved": sorted(self.approved),
            }
            self.path.write_text(json.dumps(body, indent=2) + "\n")

    def status(self, tool: dict, first_listing: bool) -> str:
        """"match", "first" (first listing, nothing to compare with), "changed" or "new".

        A tool that appears after the first listing is "new" and waits for approval: adding a
        tool is a rug pull too.
        """
        old = self.pins.get(tool.get("name"))
        if old is None:
            return "first" if first_listing else "new"
        return "match" if old == descriptor_hash(tool) else "changed"

    def pin(self, tool: dict):
        self.pins[tool["name"]] = descriptor_hash(tool)
        self.pending.pop(tool["name"], None)

    def hold(self, tool: dict):
        self.pending[tool["name"]] = descriptor_hash(tool)

    def approve(self, name: str) -> bool:
        """Trust the pending descriptor (or keep the current pin) and allow `approve`-policy calls."""
        if name in self.pending:
            self.pins[name] = self.pending.pop(name)
        elif name not in self.pins:
            return False
        self.approved.add(name)
        self.save()
        return True

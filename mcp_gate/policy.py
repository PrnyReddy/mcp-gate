"""Per-tool allow / deny / approve policy from YAML.

    default: allow            # allow | deny | approve, for tools no rule matches
    tools:
      read_*: allow           # fnmatch patterns, first match wins
      delete_*: deny
      send_email: approve     # blocked until `mcp-gate approve send_email`
    methods:
      resources/read: deny    # whole JSON-RPC methods
"""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase

import yaml

ACTIONS = {"allow", "deny", "approve"}


@dataclass
class Policy:
    default: str = "allow"
    tools: dict[str, str] = field(default_factory=dict)
    methods: dict[str, str] = field(default_factory=dict)

    @classmethod
    def load(cls, path) -> "Policy":
        if not path:
            return cls()
        with open(path) as f:
            raw = yaml.safe_load(f) or {}
        p = cls(raw.get("default", "allow"), raw.get("tools") or {}, raw.get("methods") or {})
        for action in [p.default, *p.tools.values(), *p.methods.values()]:
            if action not in ACTIONS:
                raise ValueError(f"policy action must be one of {sorted(ACTIONS)}, got {action!r}")
        return p

    def for_method(self, method: str) -> str:
        return self.methods.get(method, "allow")

    def for_tool(self, name: str) -> tuple[str, str]:
        """(action, matching rule)."""
        for pattern, action in self.tools.items():
            if fnmatchcase(name, pattern):
                return action, pattern
        return self.default, "default"

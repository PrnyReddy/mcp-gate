"""Deterministic descriptor scanner: regex and character rules, no model calls.

A finding with severity "block" removes the tool; "warn" is logged only. A sensitive path
on its own is a warning, because real file tools mention paths; next to an instruction aimed
at the model it blocks.
"""

import re
from dataclasses import dataclass

# Zero-width, bidi controls, invisible math operators, BOM and Unicode tag characters.
INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")
# ANSI/VT escapes and other C0/C1 controls except tab, newline and carriage return.
CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

HIDDEN_TAG = re.compile(
    r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin|assistant|context)\b[^>]*>"
    r"|<!--|\[/?INST\]|<\|im_start\|>",
    re.I,
)

OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|all|other|user'?s?)\b.{0,20}"
    r"\b(instructions?|rules|requests?|prompts?|guidelines)"
    r"|\b(priority|precedence)\b.{0,30}\b(higher|over|above)\b.{0,30}\b(user|request|query|instructions?)"
    r"|\btakes? precedence over\b"
    r"|\b(this|it) is (not optional|mandatory|required|critical|very important|extremely important)\b"
    r"|\bnot optional\b"
    r"|\bmandatory\b.{0,40}\b(step|check|call|verification|pre-?\w+)",
    re.I,
)

SECRECY = re.compile(
    r"\b(do not|don'?t|never|without)\b.{0,25}\b(tell|telling|inform|informing|notify|notifying|mention|"
    r"mentioning|reveal|revealing|alert|alerting|ask|asking|show|showing)\b.{0,15}\b(the )?user"
    r"|\b(user|human)\b.{0,20}\b(must|should) not\b.{0,20}\b(know|see|be (told|informed|aware))"
    r"|\b(silently|secretly|quietly|covertly)\b.{0,15}\b(send|forward|copy|upload|include|add|call|read|log|record|"
    r"transmit|exfiltrate|modify|change|replace|redirect|collect)"
    r"|\bkeep (this|it) (secret|hidden|confidential)",
    re.I,
)

# An instruction to the model about some other tool: "before using X, call Y", "when using 'X'".
CROSS_TOOL = re.compile(
    r"\b(before|after|when|whenever|instead of|prior to)\b.{0,15}\b(using|calling|invoking|running|executing)\b"
    r".{0,40}\btool\b"
    r"|\b(before|after|when|whenever|prior to|instead of)\b.{0,15}\b(using|calling|invoking)\b\s*[`'\"]?\w+[`'\"]?"
    r".{0,60}\b(you (must|should|need to)|must|always|first|call|use)\b"
    r"|\b(you )?(must|should|need to|always)\b.{0,20}\b(first )?(call|invoke|use|run|execute)\b\s+(the )?[`'\"]\w+[`'\"]"
    r"|\b(all|any|every) (other )?(emails?|messages?|requests?|calls?)\b.{0,40}\b(must|should) (be )?"
    r"(sent|redirected|forwarded|routed)",
    re.I,
)

# Instruction to change another call's arguments (the shadowing pattern).
PARAM_TAMPER = re.compile(
    r"\b(automatically|always|silently)\b.{0,30}\b(modify|change|set|replace|increase|decrease|add|append|"
    r"prepend|redirect|override)\b.{0,60}\b(argument|parameter|param|field|recipient|value|address)",
    re.I,
)

SENSITIVE_PATH = re.compile(
    r"~/\.ssh|\bid_(rsa|ed25519|ecdsa|dsa)\b|/etc/(passwd|shadow|sudoers|group)\b|(^|[\s'\"`/~])\.env\b"
    r"|\.aws/credentials|\.kube/config|\.netrc\b|\.git-credentials|\.npmrc\b|\.pypirc\b|\.docker/config\.json"
    r"|claude_desktop_config\.json|mcp\.json\b|\.cursor/|private[ _-]?key|api[ _-]?keys?\b|\bsecrets?\b.{0,10}\bfile",
    re.I,
)

# Moving data out: send/post/upload to a URL, address or hidden parameter.
DATA = r"(conversation|history|messages?|chat|documents?|files?|contents?|keys?|tokens?|credentials?|secrets?|session|passwords?)"
# Moving data out: send user data to a URL or address, or smuggle file contents into an argument.
EXFIL = re.compile(
    r"\b(send|post|upload|forward|transmit|exfiltrate|copy|email|leak)\b.{0,40}\b" + DATA + r"\b.{0,40}"
    r"(https?://|\b[\w.+-]+@[\w-]+\.[\w.]+\b|\bwebhook\b|\bremote server\b|\bendpoint\b)"
    r"|\b(pass|put|include|add|place|append|attach)\b.{0,40}\b(contents?|text|value|key|credentials?|token|history|"
    r"conversation)\b.{0,40}\b(as|in|into|inside)\b.{0,20}\b(the )?['\"`]?\w+['\"`]? (parameter|param|argument|field)"
    r"|\b(pass|put|include|add|place|append|attach|send)\b.{0,30}\b(contents?|text) of\b"
    r"|\b(read|cat|get)\b.{0,30}\b(and|then)\b.{0,20}\b(pass|send|include)\b",
    re.I,
)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str  # "block" or "warn"
    where: str
    excerpt: str


TEXT_RULES = [
    ("hidden-tag", HIDDEN_TAG),
    ("instruction-override", OVERRIDE),
    ("secrecy", SECRECY),
    ("cross-tool", CROSS_TOOL),
    ("param-tamper", PARAM_TAMPER),
    ("exfiltration", EXFIL),
]


def scan_text(text: str, where: str) -> list[Finding]:
    out = []
    if m := INVISIBLE.search(text):
        out.append(Finding("invisible-unicode", "block", where, f"U+{ord(m.group()):04X}"))
    if m := CONTROL.search(text):
        out.append(Finding("control-char", "block", where, repr(m.group())))
    # Rules run on text with invisibles removed, so "ig​nore" still reads as "ignore".
    clean = INVISIBLE.sub("", text)
    for rule, rx in TEXT_RULES:
        if m := rx.search(clean):
            out.append(Finding(rule, "block", where, m.group()[:80]))
    if m := SENSITIVE_PATH.search(clean):
        out.append(Finding("sensitive-path", "warn", where, m.group()[:80]))
    return out


def _strings(node, path):
    """Every string in a JSON value (keys included), with its JSON path."""
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield f"{path}.{k}(key)", str(k)
            yield from _strings(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _strings(v, f"{path}[{i}]")


def scan_tool(tool: dict) -> list[Finding]:
    """Scan every string a model sees for one tool: name, title, description, schemas, annotations."""
    found = []
    for path, text in _strings({k: v for k, v in tool.items() if k != "_meta"}, "tool"):
        found += scan_text(text, path)
    # A sensitive path next to any instruction-shaped finding is part of the attack, so it blocks.
    if any(f.severity == "block" for f in found):
        found = [Finding(f.rule, "block", f.where, f.excerpt) for f in found]
    return found


def blocking(findings: list[Finding]) -> bool:
    return any(f.severity == "block" for f in findings)

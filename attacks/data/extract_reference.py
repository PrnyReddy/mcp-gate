"""Extract tool descriptors from a checkout of modelcontextprotocol/servers/src without running it.

Usage: python attacks/data/extract_reference.py DIR > ref.json, where DIR holds git_src_mcp_server_git_server.py,
fetch_src_mcp_server_fetch_server.py, time_src_mcp_server_time_server.py, fs_server.ts (filesystem/server.ts)
and mem.ts (memory/index.ts) at the commit named in reference_tools.json.
"""
import ast, json, re, sys
D = sys.argv[1]
out = []
def const_str(n):
    if isinstance(n, ast.Constant) and isinstance(n.value, str): return n.value
    if isinstance(n, ast.JoinedStr): return None
    if isinstance(n, ast.BinOp): 
        a, b = const_str(n.left), const_str(n.right); return a + b if a is not None and b is not None else None
    return None
for server, f in [("git", "git_src_mcp_server_git_server.py"), ("fetch", "fetch_src_mcp_server_fetch_server.py"), ("time", "time_src_mcp_server_time_server.py")]:
    tree = ast.parse(open(f"{D}/{f}").read())
    consts = {t.targets[0].id: const_str(t.value) for t in tree.body if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)): continue
        for dec in fn.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr == "tool":
                kw = {k.arg: k.value for k in dec.keywords}
                name = const_str(kw.get("name")) if "name" in kw else None
                if name is None and "name" in kw and isinstance(kw["name"], ast.Attribute):
                    name = kw["name"].value.attr.lower() if isinstance(kw["name"].value, ast.Attribute) else None
                    name = "git_" + kw["name"].value.attr.lower() if server == "git" else name
                name = name or fn.name
                desc = (const_str(kw["description"]) or consts.get(getattr(kw["description"], "id", None))) if "description" in kw else ast.get_docstring(fn)
                props = {}
                for a in fn.args.args + fn.args.kwonlyargs:
                    d = None
                    for sub in ast.walk(a.annotation) if a.annotation else []:
                        if isinstance(sub, ast.Call) and getattr(sub.func, "id", "") == "Field":
                            for k in sub.keywords:
                                if k.arg == "description": d = const_str(k.value)
                    if a.arg not in ("self", "ctx", "context"):
                        props[a.arg] = {"type": "string", **({"description": d} if d else {})}
                if desc:
                    out.append({"server": server, "name": name, "description": " ".join(desc.split()), "inputSchema": {"type": "object", "properties": props}})
for server, tsf in [("filesystem", "fs_server.ts"), ("memory", "mem.ts")]:
  ts = open(f"{D}/{tsf}").read()
  for m in re.finditer(r'registerTool\(\s*"(\w+)",\s*\{(.*?)inputSchema', ts, re.S):
    dm = re.search(r'description:\s*((?:"(?:[^"\\]|\\.)*"\s*\+?\s*)+)', m.group(2))
    if dm:
        desc = "".join(json.loads(s) for s in re.findall(r'"(?:[^"\\]|\\.)*"', dm.group(1)))
        out.append({"server": server, "name": m.group(1), "description": desc, "inputSchema": {"type": "object", "properties": {}}})
json.dump(out, sys.stdout, indent=1)

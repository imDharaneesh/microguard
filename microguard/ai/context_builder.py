"""Build compact "code slices" for each HTTP route using Python's ast module.

A slice is what the LLM detector reads: the route, its decorators, the SQL it runs,
which path parameters reach the query and whether the handler checks ownership.
Sending a slice instead of the whole repository keeps prompts small and private.
"""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "route", "api_route"}
AUTH_HINTS = ("login_required", "jwt_required", "requires_auth", "auth_required", "permission_required",
              "get_current_user", "current_user", "Depends")
OUTBOUND_CALLS = {"requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post",
                  "urllib.request.urlopen", "urlopen"}


@dataclass
class SqlCall:
    line: int
    text: str
    dynamic: bool
    style: str
    uses_params: list[str] = field(default_factory=list)


@dataclass
class RouteSlice:
    file: str
    function: str
    line: int
    end_line: int
    path: str
    methods: list[str]
    path_params: list[str]
    decorators: list[str]
    has_auth: bool
    sql: list[SqlCall]
    owner_check: bool
    reads_request_input: bool
    outbound_from_input: bool
    source: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["route"] = self.route
        return d

    @property
    def route(self) -> str:
        return f"{'/'.join(self.methods) or 'GET'} {self.path}"


@dataclass
class SecretAssign:
    file: str
    line: int
    name: str
    value: str


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _route_info(dec: ast.expr) -> tuple[str, list[str]] | None:
    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
        return None
    method = dec.func.attr.lower()
    if method not in ROUTE_METHODS or not dec.args:
        return None
    first = dec.args[0]
    if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
        return None
    if method in ("route", "api_route"):
        methods = ["GET"]
        for kw in dec.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                methods = [e.value.upper() for e in kw.value.elts if isinstance(e, ast.Constant)]
    else:
        methods = [method.upper()]
    return first.value, methods


def _path_params(path: str) -> list[str]:
    flask = re.findall(r"<(?:[a-z]+:)?([A-Za-z_][A-Za-z0-9_]*)>", path)
    fastapi = re.findall(r"{([A-Za-z_][A-Za-z0-9_]*)}", path)
    return flask + fastapi


def _names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _sql_calls(func: ast.FunctionDef, src: str) -> list[SqlCall]:
    calls = []
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany", "raw", "text"):
            if not node.args:
                continue
            q = node.args[0]
            if isinstance(q, ast.Name):
                assign = next((st for st in ast.walk(func) if isinstance(st, ast.Assign) and len(st.targets) == 1
                               and isinstance(st.targets[0], ast.Name) and st.targets[0].id == q.id), None)
                if assign is not None:
                    q = assign.value
            text = ast.get_source_segment(src, q) or ""
            if isinstance(q, ast.JoinedStr):
                style, dynamic = "f-string", True
            elif isinstance(q, ast.BinOp):
                style, dynamic = "concatenation", True
            elif isinstance(q, ast.Call) and isinstance(q.func, ast.Attribute) and q.func.attr == "format":
                style, dynamic = "format", True
            elif isinstance(q, ast.Constant):
                style, dynamic = "parameterised" if len(node.args) > 1 else "static", False
            else:
                style, dynamic = "variable", False
            used = sorted(_names_in(node) | _names_in(q))
            calls.append(SqlCall(line=node.lineno, text=text[:300], dynamic=dynamic, style=style, uses_params=used))
    return calls


def _owner_check(func: ast.FunctionDef, src: str, owner_field: str) -> bool:
    for node in ast.walk(func):
        if isinstance(node, ast.Compare):
            seg = ast.get_source_segment(src, node) or ""
            if owner_field in seg:
                return True
    where = re.compile(r"\bwhere\b.*\b" + re.escape(owner_field) + r"\b", re.I | re.S)
    return any(where.search(call.text) for call in _sql_calls(func, src))


def _reads_input(func: ast.FunctionDef) -> bool:
    for node in ast.walk(func):
        if isinstance(node, ast.Attribute) and _dotted(node).startswith("request."):
            return True
    return False


def _outbound_from_input(func: ast.FunctionDef) -> bool:
    tainted: set[str] = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Assign) and any("request." in _dotted(n) for n in ast.walk(node.value) if isinstance(n, (ast.Attribute, ast.Call))):
            for t in node.targets:
                tainted |= _names_in(t)
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and _dotted(node.func) in OUTBOUND_CALLS and node.args:
            names = _names_in(node.args[0])
            if names & tainted or any("request." in _dotted(n) for n in ast.walk(node.args[0]) if isinstance(n, ast.Attribute)):
                return True
    return False


def build_slices(repo: Path, files: list[str] | None = None, owner_field: str = "owner_id") -> list[RouteSlice]:
    slices: list[RouteSlice] = []
    for rel in _python_files(repo, files):
        path = repo / rel
        src = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            route = None
            decorators = []
            for dec in node.decorator_list:
                info = _route_info(dec)
                if info:
                    route = info
                decorators.append(ast.get_source_segment(src, dec) or _dotted(dec))
            if not route:
                continue
            route_path, methods = route
            dec_text = " ".join(decorators) + " " + " ".join(ast.get_source_segment(src, a) or "" for a in node.args.args + node.args.defaults)
            has_auth = any(h in dec_text for h in AUTH_HINTS)
            slices.append(RouteSlice(
                file=rel, function=node.name, line=node.lineno, end_line=getattr(node, "end_lineno", node.lineno),
                path=route_path, methods=methods, path_params=_path_params(route_path), decorators=decorators,
                has_auth=has_auth, sql=_sql_calls(node, src), owner_check=_owner_check(node, src, owner_field),
                reads_request_input=_reads_input(node), outbound_from_input=_outbound_from_input(node),
                source=(ast.get_source_segment(src, node) or "")[:4000],
            ))
    return slices


def find_secret_assignments(repo: Path, files: list[str] | None = None) -> list[SecretAssign]:
    """Module-level string constants whose name looks like a credential."""
    out = []
    name_re = re.compile(r"(api[_-]?key|secret|token|password|passwd|private[_-]?key)", re.I)
    for rel in _python_files(repo, files):
        src = (repo / rel).read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                for t in node.targets:
                    if isinstance(t, ast.Name) and name_re.search(t.id) and len(node.value.value) >= 12:
                        out.append(SecretAssign(file=rel, line=node.lineno, name=t.id, value=node.value.value))
    return out


def _python_files(repo: Path, files: list[str] | None) -> list[str]:
    skip = {"tests", "test", ".venv", "venv", "node_modules", ".git", "__pycache__", "site-packages"}
    if files:
        return [f for f in files if f.endswith(".py") and (repo / f).exists() and not set(Path(f).parts) & skip]
    out = []
    for p in sorted(repo.rglob("*.py")):
        rel = p.relative_to(repo)
        if set(rel.parts) & skip or rel.name.startswith("test_"):
            continue
        out.append(str(rel).replace("\\", "/"))
    return out

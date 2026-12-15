"""Fix templates: small, predictable source edits, one family per bug class.

Each class has up to three template variants, tried in order by the Verify stage.
A template returns the new source, or None if it cannot apply safely; MicroGuard
never falls back to free-form AI rewriting.
"""

from __future__ import annotations

import ast
import difflib
import re
from collections.abc import Callable

from ..models import Finding, RepoProfile


def _find_func(tree: ast.AST, name: str | None) -> ast.FunctionDef | None:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None


def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _ends_with_call(node: ast.AST, names: tuple[str, ...]) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in names


# ---------------------------------------------------------------- IDOR

def _idor(style: str) -> Callable[[str, Finding, RepoProfile], str | None]:
    def apply(src: str, f: Finding, p: RepoProfile) -> str | None:
        tree = ast.parse(src)
        func = _find_func(tree, f.function)
        if func is None:
            return None
        target = None
        for stmt in ast.walk(func):
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) \
                    and _ends_with_call(stmt.value, ("fetchone", "first", "one_or_none", "get")):
                target = stmt
                break
        if target is None:
            return None
        var = target.targets[0].id
        lines = src.splitlines(keepends=True)
        indent = _indent_of(lines[target.lineno - 1])
        owner = f'{var}["{p.owner_field}"]' if style == "subscript" else f'getattr({var}, "{p.owner_field}", None)'
        check = (f"{indent}if {var} is None or {owner} != {p.current_user_expr}:\n"
                 f"{indent}    {p.not_found_call}\n")
        lines.insert(target.end_lineno, check)
        return "".join(lines)
    return apply


def _idor_scope_query(src: str, f: Finding, p: RepoProfile) -> str | None:
    """For UPDATE/DELETE/SELECT by ID: add 'AND <owner> = ?' and pass the current user."""
    tree = ast.parse(src)
    func = _find_func(tree, f.function)
    if func is None:
        return None
    placeholder = "?" if p.paramstyle == "qmark" else "%s"
    for call in ast.walk(func):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "execute"
                and len(call.args) == 2 and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)
                and isinstance(call.args[1], ast.Tuple)):
            continue
        sql = call.args[0].value
        if not re.search(r"\bwhere\b", sql, re.I) or re.search(r"\b(order|group|limit)\b", sql, re.I) or p.owner_field in sql:
            continue
        new_sql = sql.rstrip() + f" AND {p.owner_field} = {placeholder}"
        params = [ast.get_source_segment(src, e) or ast.unparse(e) for e in call.args[1].elts] + [p.current_user_expr]
        new_call = f"{ast.get_source_segment(src, call.func)}({new_sql!r}, ({', '.join(params)},))"
        lines = src.splitlines(keepends=True)
        stmt = next((st for st in ast.walk(func) if isinstance(st, ast.Expr) and st.value is call), None)
        if stmt is not None and stmt.lineno == stmt.end_lineno and re.match(r"\s*(update|delete)\b", sql, re.I):
            indent = _indent_of(lines[stmt.lineno - 1])
            lines[stmt.lineno - 1] = (f"{indent}_mg_result = {new_call}\n"
                                      f"{indent}if _mg_result.rowcount == 0:\n{indent}    {p.not_found_call}\n")
            return "".join(lines)
        start = sum(len(l) for l in lines[: call.lineno - 1]) + _byte_to_char(lines[call.lineno - 1], call.col_offset)
        end = sum(len(l) for l in lines[: call.end_lineno - 1]) + _byte_to_char(lines[call.end_lineno - 1], call.end_col_offset)
        return src[:start] + new_call + src[end:]
    return None


# ---------------------------------------------------------------- missing auth

def _missing_auth(src: str, f: Finding, p: RepoProfile) -> str | None:
    tree = ast.parse(src)
    func = _find_func(tree, f.function)
    if func is None or p.auth_decorator in {ast.unparse(d) for d in func.decorator_list}:
        return None
    lines = src.splitlines(keepends=True)
    def_line = func.lineno - 1
    indent = _indent_of(lines[def_line])
    lines.insert(def_line, f"{indent}@{p.auth_decorator}\n")
    return "".join(lines)


# ---------------------------------------------------------------- SQL injection

def _param_expr(expr_src: str, prefix_pct: bool, suffix_pct: bool) -> str:
    if not (prefix_pct or suffix_pct):
        return expr_src
    return 'f"' + ("%" if prefix_pct else "") + "{" + expr_src + "}" + ("%" if suffix_pct else "") + '"'


def _sql_parts(src: str, node: ast.expr) -> list[str | tuple[str]] | None:
    """Split a dynamic SQL expression into literal text and inserted expressions."""
    seg = lambda n: ast.get_source_segment(src, n) or ast.unparse(n)  # noqa: E731
    if isinstance(node, ast.JoinedStr):
        parts: list[str | tuple[str]] = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            elif isinstance(v, ast.FormattedValue) and v.conversion == -1 and v.format_spec is None:
                parts.append((seg(v.value),))
            else:
                return None
        return parts
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _sql_parts(src, node.left) if isinstance(node.left, (ast.BinOp, ast.JoinedStr)) else None
        if left is None:
            left = [node.left.value] if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) else [(seg(node.left),)]
        right = [node.right.value] if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str) else [(seg(node.right),)]
        return left + right
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" \
            and isinstance(node.func.value, ast.Constant) and not node.keywords:
        pieces = re.split(r"\{\d*\}", node.func.value.value)
        if len(pieces) - 1 != len(node.args):
            return None
        out: list[str | tuple[str]] = [pieces[0]]
        for arg, piece in zip(node.args, pieces[1:]):
            out += [(seg(arg),), piece]
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant):
        fmt = node.left.value
        if "%%" in fmt:
            return None
        args = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        pieces = re.split(r"%[sd]", fmt)
        if len(pieces) - 1 != len(args):
            return None
        out = [pieces[0]]
        for arg, piece in zip(args, pieces[1:]):
            out += [(seg(arg),), piece]
        return out
    return None


def _sqli(src: str, f: Finding, p: RepoProfile) -> str | None:
    tree = ast.parse(src)
    func = _find_func(tree, f.function)
    if func is None:
        return None
    placeholder = "?" if p.paramstyle == "qmark" else "%s"
    for call in ast.walk(func):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "execute"
                and len(call.args) == 1):
            continue
        query = call.args[0]
        if isinstance(query, ast.Name):
            assign = next((st for st in ast.walk(func) if isinstance(st, ast.Assign) and len(st.targets) == 1
                           and isinstance(st.targets[0], ast.Name) and st.targets[0].id == query.id), None)
            query = assign.value if assign else query
        parts = _sql_parts(src, query)
        if not parts or not any(isinstance(x, tuple) for x in parts):
            continue
        sql, params = "", []
        for i, part in enumerate(parts):
            if isinstance(part, str):
                sql += part
                continue
            nxt = parts[i + 1] if i + 1 < len(parts) and isinstance(parts[i + 1], str) else ""
            pre_pct = sql.endswith("'%")
            pre_q = sql.endswith("'") or pre_pct
            post_pct = nxt.startswith("%'")
            post_q = nxt.startswith("'") or post_pct
            if pre_q and post_q:
                sql = sql[: -2 if pre_pct else -1]
                parts[i + 1] = nxt[2 if post_pct else 1:]
                params.append(_param_expr(part[0], pre_pct, post_pct))
            else:
                params.append(part[0])
            sql += placeholder
        func_src = ast.get_source_segment(src, call.func)
        new_call = f"{func_src}({sql!r}, ({', '.join(params)},))"
        lines = src.splitlines(keepends=True)
        start = sum(len(l) for l in lines[: call.lineno - 1]) + _byte_to_char(lines[call.lineno - 1], call.col_offset)
        end = sum(len(l) for l in lines[: call.end_lineno - 1]) + _byte_to_char(lines[call.end_lineno - 1], call.end_col_offset)
        return src[:start] + new_call + src[end:]
    return None


def _byte_to_char(line: str, offset: int) -> int:
    return len(line.encode("utf-8")[:offset].decode("utf-8", errors="ignore"))


# ---------------------------------------------------------------- hard-coded secret

def _secret(src: str, f: Finding, p: RepoProfile) -> str | None:
    lines = src.splitlines(keepends=True)
    if not (0 < f.line <= len(lines)):
        return None
    line = lines[f.line - 1]
    m = re.match(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['\"]).+\3\s*(#.*)?$", line.rstrip("\n"))
    if not m:
        return None
    indent, name = m.group(1), m.group(2)
    lines[f.line - 1] = f'{indent}{name} = os.environ.get("{name}", "")\n'
    new = "".join(lines)
    if not re.search(r"^import os\b|^from os import|^import .*\bos\b", new, re.M):
        new = "import os\n" + new
    return new


TEMPLATES: dict[str, list[tuple[str, Callable[[str, Finding, RepoProfile], str | None]]]] = {
    "idor": [("owner-check-subscript", _idor("subscript")), ("owner-check-attribute", _idor("attribute")),
             ("scope-query-to-owner", _idor_scope_query)],
    "missing_auth": [("add-auth-decorator", _missing_auth)],
    "sqli": [("parameterised-query", _sqli)],
    "secret": [("secret-to-env-var", _secret)],
}


def unified_diff(path: str, before: str, after: str) -> str:
    return "".join(difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True),
                                        fromfile=f"a/{path}", tofile=f"b/{path}"))

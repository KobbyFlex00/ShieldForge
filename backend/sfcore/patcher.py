"""Secure-code patch generator (Doc 02, Section 6; Doc 04, Screen 3). Pure Python, no I/O.

Given a finding's CWE, language, file and line, rewrite the developer's actual code and return a unified
(Git-style) diff. Supported: SQL injection (CWE-89), XSS (CWE-79), OS command injection (CWE-78) and
insecure cookie flags (CWE-614/1004) in Python and PHP.

Principle: a wrong patch is worse than none. Every rewrite recognizes one precise code shape and returns
None for anything else; the caller then gives written guidance only (remediation_patch stays NULL).

Python rewrites use the AST for exact positions and keep the rest of the line untouched. PHP has no
parser here, so PHP rewrites are limited to single-line statements built from simple string literals and
variables.
"""
from __future__ import annotations

import ast
import difflib
import re
import shlex
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .patch_scope import canonical_cwe

MAX_SOURCE = 512 * 1024


@dataclass
class Patch:
    diff: str
    summary: str


def generate(cwe_id, language, file_path, source, line) -> Optional[Patch]:
    fam, lang = canonical_cwe(cwe_id), str(language or "").upper()
    if not fam or not source or not line or len(source) > MAX_SOURCE:
        return None
    try:
        if lang == "PYTHON":
            result = _python(fam, source, int(line))
        elif lang == "PHP":
            result = _php(fam, source, int(line))
        else:
            return None
    except (SyntaxError, ValueError, IndexError):
        return None
    if result is None:
        return None
    new_source, summary = result
    if new_source == source:
        return None
    diff = "".join(difflib.unified_diff(source.splitlines(keepends=True), new_source.splitlines(keepends=True),
                                        fromfile=f"a/{file_path}", tofile=f"b/{file_path}", n=3))
    return Patch(diff=diff, summary=summary) if diff else None


# ============================================================================================ Python
Edit = Tuple[int, int, str]  # (start offset, end offset, replacement) in characters


class _Src:
    def __init__(self, text):
        self.text = text
        self.starts = [0]
        for ln in text.splitlines(keepends=True):
            self.starts.append(self.starts[-1] + len(ln))
        self.lines = text.splitlines(keepends=True)

    def off(self, lineno, col_bytes):
        line = self.lines[lineno - 1]
        return self.starts[lineno - 1] + len(line.encode("utf-8")[:col_bytes].decode("utf-8", "replace"))

    def span(self, node):
        return self.off(node.lineno, node.col_offset), self.off(node.end_lineno, node.end_col_offset)

    def seg(self, node):
        a, b = self.span(node)
        return self.text[a:b]


def _apply(text, edits: List[Edit]):
    for a, b, rep in sorted(edits, key=lambda e: e[0], reverse=True):
        text = text[:a] + rep + text[b:]
    return text


def _py_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _covers(node, line):
    return getattr(node, "lineno", None) and node.lineno <= line <= (node.end_lineno or node.lineno)


def _enclosing_function(tree, line):
    best = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and _covers(n, line):
            if best is None or n.lineno >= best.lineno:
                best = n
    return best


def _calls_at(tree, line, pred):
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and _covers(n, line) and pred(n)]
    return sorted(calls, key=lambda n: (n.end_lineno - n.lineno, n.end_col_offset - n.col_offset))


def _attr_name(call):
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _flatten(expr) -> Optional[list]:
    """String-building expression -> list of str constants and expression nodes, or None."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return [expr.value]
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left, right = _flatten(expr.left), _flatten(expr.right)
        if left is None or right is None:
            return None
        return left + right
    if isinstance(expr, ast.JoinedStr):
        out = []
        for v in expr.values:
            if isinstance(v, ast.Constant):
                out.append(v.value)
            elif isinstance(v, ast.FormattedValue) and v.conversion == -1 and v.format_spec is None:
                out.append(v.value)
            else:
                return None
        return out
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod) and isinstance(expr.left, ast.Constant) \
            and isinstance(expr.left.value, str):
        args = expr.right.elts if isinstance(expr.right, ast.Tuple) else [expr.right]
        pieces = re.split(r"(%[sd])", expr.left.value)
        out, i = [], 0
        for p in pieces:
            if p in ("%s", "%d"):
                if i >= len(args):
                    return None
                out.append(args[i])
                i += 1
            elif "%" in p.replace("%%", ""):
                return None
            else:
                out.append(p.replace("%%", "%"))
        return out if i == len(args) else None
    return [expr]  # a single non-string expression


def _module_imports(tree):
    """Imported names, and the line after which a new stdlib `import x` goes: after the last plain
    `import` statement (stdlib imports come first by convention), else after the last import."""
    names, last_plain, last_any = set(), 0, 0
    for n in tree.body:
        if isinstance(n, ast.Import):
            names |= {a.asname or a.name for a in n.names}
            last_plain = last_any = n.end_lineno
        elif isinstance(n, ast.ImportFrom):
            names |= {f"{n.module}.{a.name}" for a in n.names} | {a.asname or a.name for a in n.names}
            last_any = n.end_lineno
    return names, last_plain or last_any


def _add_import(src: _Src, tree, stmt, name) -> List[Edit]:
    names, last = _module_imports(tree)
    if name in names:
        return []
    at = src.starts[last] if last else 0
    return [(at, at, stmt + "\n")]


def _python(fam, text, line):
    tree = ast.parse(text)
    src = _Src(text)
    if fam == "CWE-89":
        return _py_sqli(src, tree, line)
    if fam == "CWE-79":
        return _py_xss(src, tree, line)
    if fam == "CWE-78":
        return _py_cmdi(src, tree, line)
    if fam == "CWE-614":
        return _py_cookie(src, tree, line)
    return None


def _py_sqli(src, tree, line):
    calls = _calls_at(tree, line, lambda c: _attr_name(c) in ("execute", "executemany") and c.args)
    if not calls:
        return None
    call = calls[0]
    if len(call.args) > 1 or call.keywords:
        return None  # already passes parameters
    arg, assign = call.args[0], None
    if isinstance(arg, ast.Name):
        func = _enclosing_function(tree, call.lineno) or tree
        for n in ast.walk(func):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                    and n.targets[0].id == arg.id and n.lineno < call.lineno:
                if assign is None or n.lineno > assign.lineno:
                    assign = n
        if assign is None:
            return None
        expr = assign.value
    else:
        expr = arg
    parts = _flatten(expr)
    if not parts or all(isinstance(p, str) for p in parts):
        return None
    style = "?" if re.search(r"^\s*(import|from)\s+sqlite3", src.text, re.M) else "%s"
    sql, params, strip_next = "", [], None
    for p in parts:
        if isinstance(p, str):
            if strip_next and p.startswith(strip_next):
                p = p[1:]
            strip_next = None
            sql += p.replace("%", "%%") if style == "%s" else p
        else:
            if sql and sql[-1] in "'\"":
                strip_next, sql = sql[-1], sql[:-1]
            sql += style
            params.append(src.seg(p))
    tup = "(" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"
    edits = []
    if assign is not None:
        a, b = src.span(assign.value)
        edits.append((a, b, _py_str(sql)))
        a, b = src.span(arg)
        edits.append((a, b, f"{arg.id}, {tup}"))
    else:
        a, b = src.span(arg)
        edits.append((a, b, f"{_py_str(sql)}, {tup}"))
    return _apply(src.text, edits), "Builds the SQL text from constants only and passes user input as bound parameters."


def _tainted_names(func):
    names = set()
    for n in ast.walk(func):
        if isinstance(n, ast.Assign) and any(isinstance(x, ast.Name) and x.id == "request" for x in ast.walk(n.value)):
            names |= {t.id for t in n.targets if isinstance(t, ast.Name)}
    return names


def _is_request_expr(node):
    return isinstance(node, (ast.Call, ast.Subscript, ast.Attribute)) and \
        any(isinstance(x, ast.Name) and x.id == "request" for x in ast.walk(node))


def _py_xss(src, tree, line):
    func = _enclosing_function(tree, line)
    if func is None:
        return None
    stmts = [n for n in ast.walk(func) if isinstance(n, ast.stmt) and _covers(n, line) and n is not func
             and not isinstance(n, (ast.If, ast.For, ast.While, ast.With, ast.Try))]
    if not stmts:
        return None
    stmt = min(stmts, key=lambda n: n.end_lineno - n.lineno)
    tainted = _tainted_names(func)
    targets = []

    def visit(node, parent_escaped):
        escaped = parent_escaped or (isinstance(node, ast.Call) and _dotted(node.func) in
                                     ("html.escape", "escape", "markupsafe.escape", "flask.escape", "int", "float"))
        if not escaped:
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in tainted:
                targets.append(node)
                return
            if _is_request_expr(node) and not isinstance(node, ast.Attribute):
                targets.append(node)
                return
        for child in ast.iter_child_nodes(node):
            visit(child, escaped)

    value = getattr(stmt, "value", None)
    if value is None:
        return None
    visit(value, False)
    if not targets:
        return None
    edits = [(*src.span(t), f"html.escape({src.seg(t)})") for t in targets]
    edits += _add_import(src, tree, "import html", "html")
    return _apply(src.text, edits), "HTML-encodes user input with html.escape() before it is written into the response."


def _py_cmdi(src, tree, line):
    calls = _calls_at(tree, line, lambda c: _dotted(c.func) in ("os.system", "subprocess.run", "subprocess.call",
                                                                 "subprocess.check_call", "subprocess.check_output",
                                                                 "subprocess.Popen") and c.args)
    if not calls:
        return None
    call = calls[0]
    name = _dotted(call.func)
    if name != "os.system":
        shell = [k for k in call.keywords if k.arg == "shell"]
        if not shell or not (isinstance(shell[0].value, ast.Constant) and shell[0].value.value is True):
            return None
    parts = _flatten(call.args[0])
    if not parts or all(isinstance(p, str) for p in parts):
        return None
    argv = []
    for i, p in enumerate(parts):
        if isinstance(p, str):
            # A user value glued to a constant ("--host=" + h) cannot be split safely: give up.
            if (i > 0 and not isinstance(parts[i - 1], str) and p and not p[0].isspace()) or \
                    (i + 1 < len(parts) and not isinstance(parts[i + 1], str) and p and not p[-1].isspace()):
                return None
            argv += [_py_str(tok) for tok in shlex.split(p)]
        else:
            argv.append(src.seg(p))
    lst = "[" + ", ".join(argv) + "]"
    edits = []
    if name == "os.system":
        parent_is_expr_stmt = any(isinstance(n, ast.Expr) and n.value is call for n in ast.walk(tree))
        edits.append((*src.span(call), f"subprocess.run({lst}, check=False)" + ("" if parent_is_expr_stmt else ".returncode")))
        edits += _add_import(src, tree, "import subprocess", "subprocess")
    else:
        a, b = src.span(call.args[0])
        edits.append((a, b, lst))
        kw = next(k for k in call.keywords if k.arg == "shell")
        ka, kb = src.off(kw.lineno, kw.col_offset), src.span(kw.value)[1]
        before = src.text[:ka]
        ka = len(before.rstrip().rstrip(",")) if before.rstrip().endswith(",") else ka
        edits.append((ka, kb, ""))
    return _apply(src.text, edits), "Runs the command without a shell, passing user input as a separate argument."


def _py_cookie(src, tree, line):
    calls = _calls_at(tree, line, lambda c: _attr_name(c) == "set_cookie")
    if not calls:
        return None
    call = calls[0]
    kws = {k.arg: k for k in call.keywords if k.arg}
    edits, add = [], []
    for flag in ("secure", "httponly"):
        k = kws.get(flag)
        if k is None:
            add.append(f"{flag}=True")
        elif isinstance(k.value, ast.Constant) and k.value.value in (False, None):
            edits.append((*src.span(k.value), "True"))
    if "samesite" not in kws:
        add.append('samesite="Lax"')
    if not add and not edits:
        return None
    if add:
        end = src.span(call)[1] - 1  # the closing parenthesis
        before = src.text[:end].rstrip()
        sep = " " if before.endswith(",") else ", "
        edits.append((end, end, sep + ", ".join(add)))
    return _apply(src.text, edits), "Sets Secure, HttpOnly and SameSite on the cookie."


# ============================================================================================ PHP
_SUPERGLOBAL = r"\$_(?:GET|POST|REQUEST|COOKIE)\[\s*(?:'[^']*'|\"[^\"$]*\")\s*\]"
_PHP_VAR = r"\$[A-Za-z_]\w*(?:\[\s*(?:'[^']*'|\"[^\"$]*\"|\d+)\s*\])?"
_PHP_TOKEN = re.compile(r"\s*(?:(?P<sq>'(?:[^'\\]|\\.)*')|(?P<dq>\"(?:[^\"\\$]|\\.)*\")|(?P<var>" + _PHP_VAR + r"))\s*")


def _php_parts(expr):
    """'a' . $x . "b" -> ['a', '$x', 'b'] (variables kept as source text), or None if not that shape."""
    parts, pos = [], 0
    while True:
        m = _PHP_TOKEN.match(expr, pos)
        if not m:
            return None
        if m.group("sq") is not None:
            parts.append(("str", m.group("sq")[1:-1].replace("\\'", "'")))
        elif m.group("dq") is not None:
            parts.append(("str", m.group("dq")[1:-1].replace('\\"', '"')))
        else:
            parts.append(("var", m.group("var")))
        pos = m.end()
        if pos == len(expr):
            return parts
        if expr[pos] != ".":
            return None
        pos += 1


def _php_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'


def _php_tainted(lines):
    names = set()
    for ln in lines:
        m = re.match(r"\s*(\$[A-Za-z_]\w*)\s*=.*" + _SUPERGLOBAL, ln)
        if m:
            names.add(m.group(1))
    return names


def _php(fam, text, line):
    lines = text.splitlines(keepends=True)
    cur = lines[line - 1]
    indent = re.match(r"\s*", cur).group(0)
    eol = "\n" if cur.endswith("\n") else ""
    body = cur.strip()
    new, summary = None, ""
    if fam == "CWE-89":
        new, summary = _php_sqli(lines, line, body, indent)
    elif fam in ("CWE-79", "CWE-78"):
        fn = "htmlspecialchars({}, ENT_QUOTES, 'UTF-8')" if fam == "CWE-79" else "escapeshellarg({})"
        tainted = _php_tainted(lines[:line - 1])
        pattern = re.compile(_SUPERGLOBAL + "|" + "|".join(re.escape(t) + r"\b(?!\s*\[)" for t in tainted) if tainted
                             else _SUPERGLOBAL)
        if (fam == "CWE-79" and not re.match(r"(echo|print)\b", body)) or \
                (fam == "CWE-78" and not re.search(r"\b(system|exec|shell_exec|passthru|popen)\s*\(", body)):
            return None
        out, last, n = [], 0, 0
        guard = "htmlspecialchars(" if fam == "CWE-79" else "escapeshellarg("
        for m in pattern.finditer(body):
            if body[max(0, m.start() - len(guard)):m.start()] == guard:
                continue
            out.append(body[last:m.start()] + fn.format(m.group(0)))
            last, n = m.end(), n + 1
        if not n:
            return None
        new = [indent + "".join(out) + body[last:] + eol]
        summary = ("HTML-encodes user input with htmlspecialchars() before echoing it." if fam == "CWE-79"
                   else "Escapes user input with escapeshellarg() before it reaches the shell.")
    elif fam == "CWE-614":
        new, summary = _php_cookie(body, indent, eol)
    if not new:
        return None
    if isinstance(new, dict):  # CWE-89: {line index: replacement lines}, possibly two lines
        for idx in sorted(new, reverse=True):
            lines[idx:idx + 1] = new[idx]
    else:
        lines[line - 1:line] = new
    return "".join(lines), summary


def _php_sqli(lines, line, body, indent):
    m = re.match(r"(?P<lhs>\$\w+\s*=\s*)?(?:(?P<fn>mysqli_query)\(\s*(?P<conn>\$\w+)\s*,\s*(?P<a1>.+)\)|"
                 r"(?P<obj>\$\w+)->query\(\s*(?P<a2>.+)\))\s*;$", body)
    if not m:
        return None, ""
    arg = (m.group("a1") or m.group("a2")).strip()
    edits = {}
    var_line = None
    if re.fullmatch(r"\$\w+", arg):  # $sql built on an earlier line
        for i in range(line - 2, -1, -1):
            am = re.match(r"(\s*)" + re.escape(arg) + r"\s*=\s*(.+);\s*$", lines[i])
            if am:
                var_line, expr, var_indent = i, am.group(2), am.group(1)
                break
        if var_line is None:
            return None, ""
    else:
        expr = arg
    parts = _php_parts(expr)
    if not parts or not any(k == "var" for k, _ in parts):
        return None, ""
    sql, params, strip_next = "", [], None
    for kind, val in parts:
        if kind == "str":
            if strip_next and val.startswith(strip_next):
                val = val[1:]
            strip_next = None
            sql += val
        else:
            if sql and sql[-1] in "'\"":
                strip_next, sql = sql[-1], sql[:-1]
            sql += "?"
            params.append(val)
    lhs = (m.group("lhs") or "").strip()
    eol = "\n"
    if m.group("fn"):
        conn = m.group("conn")
        new = [f"{indent}$stmt = mysqli_prepare({conn}, {_php_str(sql)});{eol}",
               f"{indent}mysqli_stmt_bind_param($stmt, \"{'s' * len(params)}\", {', '.join(params)});{eol}",
               f"{indent}mysqli_stmt_execute($stmt);{eol}"]
        if lhs:
            new.append(f"{indent}{lhs} mysqli_stmt_get_result($stmt);{eol}")
    else:
        obj = m.group("obj")
        new = [f"{indent}$stmt = {obj}->prepare({_php_str(sql)});{eol}",
               f"{indent}$stmt->execute([{', '.join(params)}]);{eol}"]
        if lhs:
            new.append(f"{indent}{lhs} $stmt;{eol}")
    edits[line - 1] = new
    if var_line is not None:
        edits[var_line] = []  # the concatenated query string is no longer needed
    return edits, "Uses a prepared statement: the SQL text is constant and user input is bound as a parameter."


def _php_cookie(body, indent, eol):
    m = re.match(r"setcookie\((?P<args>.*)\)\s*;$", body)
    if not m:
        return None, ""
    args = m.group("args")
    two = re.fullmatch(r"\s*([^,\[\]()]+?)\s*,\s*([^,\[\]()]+?)\s*", args)
    if two:
        new = (f"setcookie({two.group(1)}, {two.group(2)}, ['secure' => true, 'httponly' => true, "
               f"'samesite' => 'Lax']);")
        return [indent + new + eol], "Sets Secure, HttpOnly and SameSite on the cookie."
    arr = re.fullmatch(r"\s*([^,\[\]()]+?)\s*,\s*([^,\[\]()]+?)\s*,\s*\[(?P<opts>[^\[\]]*)\]\s*", args)
    if arr:
        opts = arr.group("opts").strip().rstrip(",")
        items = [o.strip() for o in opts.split(",") if o.strip()] if opts else []
        keep = [o for o in items if not re.match(r"['\"](secure|httponly)['\"]\s*=>", o)]
        has_samesite = any(re.match(r"['\"]samesite['\"]\s*=>", o) for o in keep)
        new_items = keep + ["'secure' => true", "'httponly' => true"] + ([] if has_samesite else ["'samesite' => 'Lax'"])
        new = f"setcookie({arr.group(1)}, {arr.group(2)}, [{', '.join(new_items)}]);"
        return [indent + new + eol], "Sets Secure, HttpOnly and SameSite on the cookie."
    return None, ""

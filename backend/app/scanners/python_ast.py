"""Python AST-based security checks and structure extraction.

The repository code is *parsed*, never imported or executed.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass

from app.scanners.rules import Rule

AST_RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("AA-PY-001", "SQL query built with string formatting",
         "A SQL statement is constructed with an f-string, % formatting, .format() or concatenation and passed to an execute() call. "
         "User-influenced values in the string enable SQL injection.",
         "high", "high", ("injection", "input_validation", "secure_development"),
         "Use parameter binding: cursor.execute(\"... WHERE id = %s\", (user_id,)) or SQLAlchemy bound parameters.",
         cwe="CWE-89", impact="Database read/write/delete by an attacker; authentication bypass."),
    Rule("AA-PY-002", "Shell command with dynamic input",
         "subprocess is invoked with shell=True (or os.system/os.popen) using a non-constant command string.",
         "high", "high", ("injection", "secure_development"),
         "Pass an argument list without shell=True and validate inputs against an allow-list (shlex.quote is a last resort).",
         cwe="CWE-78", impact="Arbitrary command execution on the server."),
    Rule("AA-PY-003", "Dynamic code evaluation",
         "eval()/exec() is called on a non-constant expression.", "high", "medium", ("injection", "secure_development"),
         "Remove eval/exec. Use ast.literal_eval for literals or an explicit dispatch table.", cwe="CWE-95"),
    Rule("AA-PY-004", "Unsafe deserialisation",
         "pickle/marshal/shelve loading or yaml.load without a safe loader can execute arbitrary code when fed untrusted data.",
         "high", "high", ("deserialization", "input_validation", "secure_development"),
         "Use JSON or yaml.safe_load. Never unpickle data from untrusted sources.", cwe="CWE-502",
         impact="Remote code execution if an attacker controls the serialized data."),
    Rule("AA-PY-005", "Weak hash used for credentials",
         "MD5/SHA-1 (or an unsalted fast hash) is used in a password or credential context.",
         "high", "high", ("cryptography", "authentication"),
         "Store passwords with Argon2id, scrypt or bcrypt (e.g. argon2-cffi, passlib, werkzeug.security).", cwe="CWE-916",
         impact="Leaked password hashes can be cracked quickly, exposing user accounts."),
    Rule("AA-PY-006", "Weak hash algorithm (MD5/SHA-1)",
         "MD5/SHA-1 are broken for security purposes.", "medium", "medium", ("cryptography",),
         "Use hashlib.sha256 or better; pass usedforsecurity=False for non-security checksums.", cwe="CWE-327"),
    Rule("AA-PY-007", "TLS certificate verification disabled",
         "An HTTP client call passes verify=False, disabling certificate validation.", "high", "high",
         ("transport_security", "cryptography"), "Remove verify=False; configure a CA bundle for private PKI.", cwe="CWE-295"),
    Rule("AA-PY-008", "Flask/Django debug mode enabled in code",
         "The application is started with debug=True. The Werkzeug debugger allows arbitrary code execution if exposed.",
         "medium", "high", ("debug", "configuration", "error_handling"),
         "Read debug mode from environment configuration and default it to off.", cwe="CWE-489"),
    Rule("AA-PY-009", "Sensitive route without an authentication guard",
         "A route whose path or name suggests administrative or destructive functionality has no authentication/authorization decorator "
         "and does not reference an authenticated user in its body.",
         "high", "low", ("access_control", "authorization", "authentication"),
         "Protect the route with an authentication decorator/dependency and an explicit authorization check (role/permission).",
         cwe="CWE-862", impact="Unauthenticated users may perform privileged operations.",
         false_positive_notes="Authorization may be enforced by middleware or an API gateway not visible in this file."),
    Rule("AA-PY-010", "Exception silently swallowed",
         "An exception handler catches everything and does nothing, hiding failures from monitoring and audit trails.",
         "low", "high", ("error_handling", "logging", "monitoring"),
         "Catch specific exceptions and log them (with context) before handling.", cwe="CWE-390"),
    Rule("AA-PY-011", "JWT signature verification disabled",
         "jwt.decode is called with signature verification disabled or with the 'none' algorithm allowed.",
         "high", "high", ("authentication", "session_management"),
         "Always verify signatures with an explicit algorithms=[...] allow-list.", cwe="CWE-347"),
    Rule("AA-PY-012", "Insecure randomness for security values",
         "The random module is used to generate a token, password, OTP or key. Its output is predictable.",
         "medium", "medium", ("cryptography", "authentication"),
         "Use the secrets module (secrets.token_urlsafe, secrets.choice).", cwe="CWE-338"),
    Rule("AA-PY-013", "Plaintext password comparison",
         "A password is compared with == against a stored value, which implies plaintext storage and is not constant-time.",
         "high", "medium", ("authentication", "cryptography"),
         "Store a slow salted hash and verify with the hashing library's verify() function.", cwe="CWE-256"),
    Rule("AA-PY-014", "Exception details returned to the client",
         "Raw exception text or a traceback is returned in an HTTP response.", "medium", "medium",
         ("error_handling", "data_protection"),
         "Return a generic error with a correlation id and log details server-side.", cwe="CWE-209"),
    Rule("AA-PY-015", "Hard-coded application secret key",
         "A framework SECRET_KEY / JWT signing key is assigned a constant string.", "high", "high",
         ("secrets", "cryptography", "session_management"),
         "Load the key from a secret manager or environment variable and rotate the exposed value.", cwe="CWE-798"),
    Rule("AA-PY-016", "Temporary file created insecurely",
         "tempfile.mktemp() is race-prone and can be exploited to overwrite files.", "medium", "high",
         ("secure_development",), "Use tempfile.NamedTemporaryFile or mkstemp.", cwe="CWE-377"),
]}

_SQL_WORDS = ("select ", "insert ", "update ", "delete ", "drop ", " where ", "create table", "alter table")
_EXEC_ATTRS = {"execute", "executemany", "executescript", "raw", "mogrify"}
_AUTH_HINTS = ("login", "auth", "permission", "require", "role", "admin_required", "jwt", "token", "protected", "secured")
_SENSITIVE_ROUTE = ("admin", "delete", "remove", "destroy", "purge", "drop", "reset", "export", "users", "impersonate", "debug")
_SECURITY_NAMES = ("token", "password", "passwd", "secret", "otp", "nonce", "salt", "api_key", "apikey", "session", "reset_code")


@dataclass
class AstHit:
    rule_id: str
    line: int
    end_line: int
    note: str | None = None


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _string_text(node: ast.AST) -> str:
    """Best-effort literal text of a string-building expression."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(_string_text(v) for v in node.values)
    if isinstance(node, ast.BinOp):
        return _string_text(node.left) + _string_text(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _string_text(node.func.value)
    return ""


def _is_dynamic_string(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _looks_sql(text: str) -> bool:
    t = " " + text.lower() + " "
    return any(w in t for w in _SQL_WORDS)


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _is_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


class _Visitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.hits: list[AstHit] = []
        self.sql_vars: list[dict[str, int]] = [{}]  # per-function scope: var name -> line of dynamic SQL assignment
        self.func_stack: list[str] = []

    def _hit(self, rule_id: str, node: ast.AST, note: str | None = None) -> None:
        line = getattr(node, "lineno", 1)
        end = getattr(node, "end_lineno", line) or line
        self.hits.append(AstHit(rule_id, line, end, note))

    # ---- scopes -------------------------------------------------------
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._check_route(node)
        self.sql_vars.append({})
        self.func_stack.append(node.name)
        self.generic_visit(node)
        self.func_stack.pop()
        self.sql_vars.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # noqa: N815

    def _check_route(self, node: ast.FunctionDef) -> None:
        route_path = None
        decorator_names: list[str] = []
        for dec in node.decorator_list:
            name = _dotted(dec).lower()
            decorator_names.append(name)
            if isinstance(dec, ast.Call) and name.split(".")[-1] in {"route", "get", "post", "put", "delete", "patch", "api_route"}:
                if dec.args:
                    route_path = _const_str(dec.args[0])
        if route_path is None:
            return
        label = f"{route_path} {node.name}".lower()
        if any(s in label for s in ("login", "signin", "sign_in", "authenticate", "/token")):
            src = "\n".join(ast.unparse(s) for s in node.body).lower()
            if not any(k in src for k in ("logger.", "logging.", "log.", "audit", "app.logger", "current_app.logger")):
                self._hit("AA-PY-017", node, f"login handler {node.name}")
        if not any(s in label for s in _SENSITIVE_ROUTE):
            return
        if any(any(h in d for h in _AUTH_HINTS) for d in decorator_names):
            return
        # FastAPI dependencies in parameters
        for arg in node.args.args + node.args.kwonlyargs:
            if any(h in arg.arg.lower() for h in ("user", "auth", "token", "principal", "current")):
                return
        for default in node.args.defaults + node.args.kw_defaults:
            if default is not None and any(h in ast.unparse(default).lower() for h in _AUTH_HINTS + ("current_user",)):
                return
        body_src = "\n".join(ast.unparse(s) for s in node.body).lower()
        if any(h in body_src for h in ("current_user", "is_authenticated", "check_permission", "has_role", "abort(401", "abort(403", "verify_token", "session['user", 'session["user', "g.user", "request.user")):
            return
        self._hit("AA-PY-009", node, f"route {route_path!r} ({node.name})")

    # ---- assignments (SQL dataflow, secret keys, randomness) --------------------
    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        if _is_dynamic_string(node.value) and _looks_sql(_string_text(node.value)):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.sql_vars[-1][t.id] = node.lineno
        for t in node.targets:
            tname = _dotted(t) if not isinstance(t, ast.Subscript) else (_const_str(t.slice) or "")
            low = tname.lower()
            val = _const_str(node.value)
            if val is not None and len(val) >= 8 and (low.endswith("secret_key") or low in {"jwt_secret", "jwt_secret_key", "secret", "signing_key"}):
                if not val.startswith(("${", "<", "os.environ")):
                    self._hit("AA-PY-015", node)
            if isinstance(node.value, ast.Call) and _dotted(node.value.func).startswith("random.") and any(s in low for s in _SECURITY_NAMES):
                self._hit("AA-PY-012", node)
        self.generic_visit(node)

    # ---- calls --------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        name = _dotted(node.func)
        lname = name.lower()
        attr = name.split(".")[-1]

        # SQL
        if attr in _EXEC_ATTRS or lname.endswith("sqlalchemy.text") or lname == "text":
            if node.args:
                first = node.args[0]
                if _is_dynamic_string(first) and _looks_sql(_string_text(first)):
                    self._hit("AA-PY-001", node)
                elif isinstance(first, ast.Name) and first.id in self.sql_vars[-1]:
                    self._hit("AA-PY-001", node, f"query variable {first.id!r} built at line {self.sql_vars[-1][first.id]}")

        # Command execution
        if lname in {"os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput"}:
            if node.args and _const_str(node.args[0]) is None:
                self._hit("AA-PY-002", node)
        if lname.startswith("subprocess.") and _is_true(_kw(node, "shell")):
            if node.args and _const_str(node.args[0]) is None:
                self._hit("AA-PY-002", node)

        # eval / exec
        if name in {"eval", "exec"} and node.args and _const_str(node.args[0]) is None:
            self._hit("AA-PY-003", node)

        # Deserialisation
        if lname in {"pickle.loads", "pickle.load", "cpickle.loads", "cpickle.load", "marshal.loads", "marshal.load",
                     "shelve.open", "dill.loads", "jsonpickle.decode", "pandas.read_pickle"}:
            self._hit("AA-PY-004", node)
        if lname == "yaml.load" or lname == "yaml.load_all":
            loader = _kw(node, "Loader")
            loader_name = _dotted(loader) if loader is not None else (_dotted(node.args[1]) if len(node.args) > 1 else "")
            if "safe" not in loader_name.lower() and "base" not in loader_name.lower():
                self._hit("AA-PY-004", node)
        if lname == "yaml.unsafe_load":
            self._hit("AA-PY-004", node)

        # Weak hashing
        weak = lname in {"hashlib.md5", "hashlib.sha1", "md5.new", "sha.new"} or (
            lname == "hashlib.new" and node.args and (_const_str(node.args[0]) or "").lower() in {"md5", "sha1"})
        if weak and not _is_false(_kw(node, "usedforsecurity")):
            ctx = (self.func_stack[-1] if self.func_stack else "") + " " + ast.unparse(node)
            if any(s in ctx.lower() for s in ("password", "passwd", "pwd", "credential", "secret")):
                self._hit("AA-PY-005", node)
            else:
                self._hit("AA-PY-006", node)

        # TLS verification
        if _is_false(_kw(node, "verify")) and (lname.startswith(("requests.", "httpx.", "session.", "client.", "self.session", "aiohttp")) or attr in {"get", "post", "put", "delete", "patch", "request", "Client", "AsyncClient", "head"}):
            self._hit("AA-PY-007", node)
        if lname in {"ssl._create_unverified_context"}:
            self._hit("AA-PY-007", node)

        # Debug mode
        if attr == "run" and _is_true(_kw(node, "debug")):
            self._hit("AA-PY-008", node)

        # JWT
        if lname.endswith("jwt.decode"):
            opts = _kw(node, "options")
            if opts is not None and "verify_signature" in ast.unparse(opts) and "False" in ast.unparse(opts):
                self._hit("AA-PY-011", node)
            if _is_false(_kw(node, "verify")):
                self._hit("AA-PY-011", node)
            algs = _kw(node, "algorithms")
            if algs is not None and "none" in ast.unparse(algs).lower():
                self._hit("AA-PY-011", node)

        # Insecure temp file
        if lname == "tempfile.mktemp":
            self._hit("AA-PY-016", node)

        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:  # noqa: N802
        broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"})
        if broad and len(node.body) == 1 and isinstance(node.body[0], (ast.Pass, ast.Continue)):
            self._hit("AA-PY-010", node)
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:  # noqa: N802
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left = ast.unparse(node.left).lower()
            right = ast.unparse(node.comparators[0]).lower()
            if ("password" in left and "password" in right) and not any(
                h in left + right for h in ("hash", "verify", "check_", "confirm", "repeat", "len(", "none", "''", '""', "new_password")):
                self._hit("AA-PY-013", node)
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:  # noqa: N802
        if node.value is not None:
            src = ast.unparse(node.value)
            if "traceback.format_exc()" in src or ("str(e)" in src or "str(exc)" in src or "repr(e)" in src) and any(
                k in src for k in ("jsonify", "Response", "JSONResponse", "{", "HTTPException", "make_response", ", 500")):
                self._hit("AA-PY-014", node)
        self.generic_visit(node)


def analyse_python(source: str) -> list[AstHit]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return []
    v = _Visitor()
    try:
        v.visit(tree)
    except RecursionError:  # pathological nesting
        pass
    # de-duplicate same rule on same line
    seen: set[tuple[str, int]] = set()
    out = []
    for h in v.hits:
        key = (h.rule_id, h.line)
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out


@dataclass
class Symbol:
    kind: str  # function | class | method
    name: str
    start_line: int
    end_line: int
    decorators: list[str]


def extract_python_symbols(source: str) -> tuple[list[Symbol], list[str]]:
    """Return top-level/class-level symbols and imported module names."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return [], []
    symbols: list[Symbol] = []
    imports: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([d.lineno for d in node.decorator_list] + [node.lineno])
            symbols.append(Symbol("function", node.name, start, node.end_lineno or node.lineno, [_dotted(d) for d in node.decorator_list]))
        elif isinstance(node, ast.ClassDef):
            start = min([d.lineno for d in node.decorator_list] + [node.lineno])
            symbols.append(Symbol("class", node.name, start, node.end_lineno or node.lineno, [_dotted(d) for d in node.decorator_list]))
        elif isinstance(node, ast.Import):
            imports.extend(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    return symbols, imports

"""Built-in deterministic scanner (the 'body'). Rules are our own.

Python uses the AST with a light taint hint (does the sink argument come from a
function parameter or request/input data?). Other languages use conservative
regex rules. Everything becomes a *lead*, never a finding: the LLM stages and
sandbox decide what survives.
"""
from __future__ import annotations
import ast
import hashlib
import re

SEV_W = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# rule id -> (title, cwe, severity hint)
PY_RULES = {
    "PY-EVAL-EXEC": ("Dynamic code execution (eval/exec) on non-constant input", "CWE-95", "high"),
    "PY-OS-COMMAND": ("OS command built from non-constant input", "CWE-78", "high"),
    "PY-SHELL-TRUE": ("subprocess with shell=True and non-constant command", "CWE-78", "high"),
    "PY-DESERIALIZE": ("Unsafe deserialization (pickle/marshal)", "CWE-502", "high"),
    "PY-YAML-LOAD": ("yaml.load without a safe loader", "CWE-502", "high"),
    "PY-SQL-INJECTION": ("SQL built by string formatting", "CWE-89", "high"),
    "PY-PATH-TRAVERSAL": ("File path built from non-constant input", "CWE-22", "medium"),
    "PY-SSRF": ("Outbound request to non-constant URL", "CWE-918", "medium"),
    "PY-SSTI": ("Template rendered from non-constant string", "CWE-1336", "high"),
    "PY-OPEN-REDIRECT": ("Redirect to non-constant target", "CWE-601", "low"),
    "PY-WEAK-HASH": ("MD5/SHA1 used (check whether security-relevant)", "CWE-327", "low"),
    "PY-TLS-VERIFY": ("TLS verification disabled", "CWE-295", "medium"),
    "PY-DEBUG-ON": ("Debug mode enabled on a web server", "CWE-489", "medium"),
    "PY-JWT-NOVERIFY": ("JWT decoded without verifying its signature", "CWE-347", "high"),
    "PY-TEMPFILE": ("Insecure temporary file name (mktemp)", "CWE-377", "low"),
}

_SANITIZER = re.compile(r"\b(secure_filename|basename|escape|quote|quote_plus|int|float|uuid\w*)\(")
_TAINT_SRC = re.compile(r"\b(request|input|argv|environ|getenv)\b")
_SQL_METHODS = {"execute", "executemany", "executescript", "raw"}
_SUBPROC = {"run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput"}


def dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        return dotted(node.func) + "()." + ".".join(reversed(parts))
    return ".".join(reversed(parts))


def _is_const(e) -> bool:
    return isinstance(e, ast.Constant)


def _dyn_string(e) -> bool:
    """Is this expression a string assembled from non-constant pieces?"""
    if isinstance(e, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in e.values)
    if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.Mod)):
        return not (_is_const(e.left) and _is_const(e.right)) and (
            _strish(e.left) or _strish(e.right))
    if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "format":
        return _is_const(e.func.value) and bool(e.args or e.keywords)
    return False


def _strish(e) -> bool:
    return (isinstance(e, ast.Constant) and isinstance(e.value, str)) or _dyn_string(e) or \
        isinstance(e, ast.JoinedStr) or (isinstance(e, ast.BinOp) and (_strish(e.left) or _strish(e.right)))


def _names(e):
    return {n.id for n in ast.walk(e) if isinstance(n, ast.Name)}


class PyScanner(ast.NodeVisitor):
    def __init__(self, relpath, text):
        self.rel, self.lines = relpath, text.splitlines()
        self.hits = []
        self.scopes = [("<module>", set(), set())]   # (name, tainted names, dynamic-string names)

    # --- scope handling -------------------------------------------------
    def _enter(self, node):
        a = node.args
        params = {x.arg for x in a.args + a.kwonlyargs + a.posonlyargs}
        for x in (a.vararg, a.kwarg):
            if x:
                params.add(x.arg)
        params -= {"self", "cls"}
        tainted, dyn = set(params), set()
        for _ in range(2):  # two passes approximate propagation
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign):
                    tgt = {n.id for t in sub.targets for n in ast.walk(t) if isinstance(n, ast.Name)}
                    src = ast.unparse(sub.value)
                    if _SANITIZER.search(src):                 # secure_filename(), basename(), int() ... break the taint
                        tainted -= tgt
                    elif _names(sub.value) & tainted or _TAINT_SRC.search(src):
                        tainted |= tgt
                    if _dyn_string(sub.value):
                        dyn |= tgt
        self.scopes.append((node.name, tainted, dyn))

    def visit_FunctionDef(self, node):
        self._enter(node)
        self.generic_visit(node)
        self.scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def _tainted(self, e) -> bool:
        if e is None:
            return False
        _, tainted, _ = self.scopes[-1]
        return bool(_names(e) & tainted) or bool(_TAINT_SRC.search(ast.unparse(e)))

    def _hit(self, rule, node, tainted):
        title, cwe, sev = PY_RULES[rule]
        self.hits.append(dict(rule=rule, title=title, cwe=cwe, sev=sev, line=node.lineno,
                              end_line=getattr(node, "end_lineno", node.lineno),
                              func=self.scopes[-1][0], tainted_hint=bool(tainted)))

    # --- rules ----------------------------------------------------------
    def visit_Call(self, node):
        n = dotted(node.func)
        last = n.split(".")[-1]
        first = node.args[0] if node.args else None
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        nonconst = first is not None and not _is_const(first)
        tainted = self._tainted(first)
        dynnames = self.scopes[-1][2]

        if n in ("eval", "exec") and nonconst:
            self._hit("PY-EVAL-EXEC", node, tainted)
        elif n in ("os.system", "os.popen", "commands.getoutput") and nonconst:
            self._hit("PY-OS-COMMAND", node, tainted)
        elif n.startswith("subprocess.") and last in _SUBPROC:
            sh = kw.get("shell")
            if isinstance(sh, ast.Constant) and sh.value is True and nonconst:
                self._hit("PY-SHELL-TRUE", node, tainted)
        elif n in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads",
                   "dill.loads", "jsonpickle.decode"):
            self._hit("PY-DESERIALIZE", node, tainted)
        elif n == "yaml.load":
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if not (loader is not None and "Safe" in ast.unparse(loader)):
                self._hit("PY-YAML-LOAD", node, tainted)
        elif last in _SQL_METHODS and first is not None:
            if _dyn_string(first) or (isinstance(first, ast.Name) and first.id in dynnames):
                self._hit("PY-SQL-INJECTION", node, True if tainted or _names(first) else False)
        elif n in ("hashlib.md5", "hashlib.sha1", "md5", "sha1"):
            ufs = kw.get("usedforsecurity")
            if not (isinstance(ufs, ast.Constant) and ufs.value is False):
                self._hit("PY-WEAK-HASH", node, False)
        elif n.split(".")[0] in ("requests", "httpx", "session") and kw.get("verify") is not None \
                and isinstance(kw["verify"], ast.Constant) and kw["verify"].value is False:
            self._hit("PY-TLS-VERIFY", node, False)
        elif last == "run" and isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
            self._hit("PY-DEBUG-ON", node, False)
        elif n == "tempfile.mktemp":
            self._hit("PY-TEMPFILE", node, False)
        elif n == "open" and nonconst and tainted:
            self._hit("PY-PATH-TRAVERSAL", node, True)
        elif last in ("send_file", "send_from_directory", "FileResponse") and tainted:
            self._hit("PY-PATH-TRAVERSAL", node, True)
        elif n in ("render_template_string", "Template") and nonconst and (
                tainted or _dyn_string(first) or (isinstance(first, ast.Name) and first.id in dynnames)):
            self._hit("PY-SSTI", node, True)
        elif n in ("jwt.decode", "jose.jwt.decode") and (
                (isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False) or
                bool(re.search(r"verify_signature['\"]\s*:\s*False", ast.unparse(kw["options"]) if "options" in kw else ""))):
            self._hit("PY-JWT-NOVERIFY", node, False)
        elif last == "redirect" and tainted:
            self._hit("PY-OPEN-REDIRECT", node, True)
        elif (n in ("urlopen", "urllib.request.urlopen") or
              (n.split(".")[0] in ("requests", "httpx") and last in ("get", "post", "put", "request"))) \
                and nonconst and tainted:
            self._hit("PY-SSRF", node, True)
        self.generic_visit(node)


# ---------------- regex rules for other languages ----------------------
R = re.compile
RX = [
    ("JS-EVAL", "eval / new Function on dynamic input", "CWE-95", "high", ("js", "ts"),
     R(r"\beval\s*\(\s*[^'\"\s)]|new\s+Function\s*\(")),
    ("JS-CMD-EXEC", "Shell command built from dynamic string", "CWE-78", "high", ("js", "ts"),
     R(r"\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+|[A-Za-z_]\w*\s*[,)])")),
    ("JS-DOM-XSS", "Raw HTML sink (innerHTML / document.write)", "CWE-79", "medium", ("js", "ts"),
     R(r"\.innerHTML\s*=(?!=)|dangerouslySetInnerHTML|document\.write\s*\(")),
    ("JS-SQL-CONCAT", "SQL built by concatenation/template", "CWE-89", "high", ("js", "ts"),
     R(r"(query|execute|all|get|run)\s*\(\s*(`[^`]*(SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{|['\"][^'\"]*(SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*\+)", re.I)),
    ("JS-TLS-OFF", "TLS verification disabled", "CWE-295", "medium", ("js", "ts"),
     R(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0")),
    ("JS-NOSQL-WHERE", "MongoDB $where built from a string (NoSQL/JS injection)", "CWE-943", "high", ("js", "ts"),
     R(r"\$where['\"]?\s*:\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)")),
    ("JS-DESERIALIZE", "Unsafe deserialization (node-serialize style unserialize)", "CWE-502", "high", ("js", "ts"),
     R(r"\bunserialize\s*\(")),
    ("JS-XXE", "XML parser with external entities enabled", "CWE-611", "high", ("js", "ts"),
     R(r"noent['\"]?\s*:\s*true")),
    ("JS-WEAK-HASH", "MD5/SHA1 used (check whether security-relevant)", "CWE-327", "low", ("js", "ts"),
     R(r"createHash\(\s*['\"](?:md5|sha1)['\"]|\bmd5\s*\(\s*[^)\s]")),
    ("JS-HARDCODED-HMAC", "HMAC/JWT key written as a string literal", "CWE-798", "high", ("js", "ts"),
     R(r"createHmac\(\s*['\"]\w+['\"]\s*,\s*['\"][^'\"]{6,}['\"]|jwt\.(?:sign|verify)\([^,]+,\s*['\"][^'\"]{6,}['\"]")),
    ("JS-VM-EXEC", "Code run through the vm module (not a security sandbox)", "CWE-94", "medium", ("js", "ts"),
     R(r"\bvm\.(?:runIn\w+|Script)\s*\(|new\s+vm\.Script")),
    ("JS-ANGULAR-BYPASS", "Angular sanitizer bypassed (bypassSecurityTrust*)", "CWE-79", "medium", ("js", "ts"),
     R(r"bypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\s*\(")),
    ("JS-YAML-LOAD", "yaml.load on possibly untrusted text", "CWE-502", "low", ("js", "ts"),
     R(r"\byaml\.load\s*\(")),
    ("JS-CORS-WILDCARD", "CORS allows every origin (Access-Control-Allow-Origin: *)", "CWE-942", "low", ("js", "ts"),
     R(r"(?i)access-control-allow-origin['\"]?\s*[:,]\s*['\"]\*['\"]")),
    ("JS-ERROR-LEAK", "Internal error text may be returned to the client", "CWE-209", "low", ("js", "ts"),
     R(r"^(?!.*console\.)(?=.*[:(]).*\b(?:err|error|ex|e)\.(?:message|stack)\b")),
    ("GO-SHELL", "Shell invoked via exec.Command", "CWE-78", "high", ("go",),
     R(r"exec\.Command\(\s*\"(sh|bash)\"\s*,\s*\"-c\"")),
    ("GO-SQL-FMT", "SQL built with fmt.Sprintf/concat", "CWE-89", "high", ("go",),
     R(r"\.(Query|Exec|QueryRow)\w*\(\s*(fmt\.Sprintf|\"[^\"]*\"\s*\+)")),
    ("GO-TLS-OFF", "TLS verification disabled", "CWE-295", "medium", ("go",),
     R(r"InsecureSkipVerify\s*:\s*true")),
    ("PHP-INPUT-SINK", "Superglobal flows into dangerous function", "CWE-94", "high", ("php",),
     R(r"\b(eval|assert|system|exec|shell_exec|passthru|popen|include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)")),
    ("JAVA-EXEC", "Runtime.exec / ProcessBuilder with dynamic input", "CWE-78", "high", ("java",),
     R(r"Runtime\.getRuntime\(\)\.exec\(|new\s+ProcessBuilder\(")),
    ("JAVA-DESERIALIZE", "Java native deserialization", "CWE-502", "high", ("java",),
     R(r"new\s+ObjectInputStream\(")),
    ("JAVA-SQL-CONCAT", "SQL built by concatenation", "CWE-89", "high", ("java",),
     R(r"(executeQuery|executeUpdate|prepareStatement|createQuery)\s*\(\s*\"[^\"]*\"\s*\+")),
    ("C-UNSAFE-STR", "Unbounded string function", "CWE-120", "high", ("c", "cpp"),
     R(r"\b(strcpy|strcat|sprintf|gets)\s*\(")),
    ("C-SYSTEM", "system() call", "CWE-78", "medium", ("c", "cpp"),
     R(r"\bsystem\s*\(\s*[^\"\s)]")),
    ("RB-EVAL-SYS", "eval/system/Marshal on dynamic input", "CWE-95", "high", ("rb",),
     R(r"\b(eval|system|exec)\s*\(\s*[^\"'\s)]|Marshal\.load|YAML\.load\s*\(")),
]

_SECRET_PATTERNS = [
    ("SECRET-AWS-KEY", "AWS access key id in source", R(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SECRET-PRIVATE-KEY", "Private key material in source",
     R(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("SECRET-HARDCODED", "Hard-coded credential",
     R(r"(?i)(api[_-]?key|secret|passwd|password|token|private[_-]?key)\w*['\"\]]*\s*[:=]\s*['\"]([^'\"]{6,})['\"]")),
]
_VERSIONISH = R(r"^[~^<>=\s]*v?\d+(?:\.[\dxX*]+){0,3}(?:[-+][\w.]+)?$")
_PROSE_KEY = R(r"(?i)message|error|msg|label|placeholder|text|hint|regex|pattern|prompt|title|desc|invalid|required")
_PLACEHOLDER = R(r"(?i)example|changeme|xxxx|your[_-]|<.*>|\$\{|%\(|test|dummy|placeholder|\*{3,}|process\.env|os\.environ|getenv")

EXT_LANG = {".py": "py", ".js": "js", ".jsx": "js", ".mjs": "js", ".ts": "ts", ".tsx": "ts",
            ".go": "go", ".php": "php", ".java": "java", ".c": "c", ".h": "c", ".cc": "cpp",
            ".cpp": "cpp", ".rb": "rb", ".rs": "rs", ".kt": "java"}


# ---------------- JS/TS light taint flow ----------------------------------
_JS_SRC = R(r"(searchParams\.get\(|\breq(?:uest)?\.(?:query|body|params|headers|cookies)\b|"
            r"\brequest\.(?:json|formData|text)\(\)|nextUrl\.searchParams|\bctx\.(?:query|params|request\.body)\b|"
            r"location\.(?:search|hash))")
_JS_DECL = R(r"^\s*(?:export\s+)?(?:const|let|var)\s+(?:\{([^}]*)\}|([A-Za-z_$][\w$]*))\s*(?::[^=]+)?=\s*(.+)$")
_JS_ASSIGN = R(r"^\s*([A-Za-z_$][\w$]*)\s*=\s*(.+)$")
_JS_SSRF = R(r"\b(?:fetch|axios(?:\.(?:get|post|put|request))?|got(?:\.(?:get|post))?|needle(?:\.(?:get|post|put|request))?|superagent\.(?:get|post)|"
             r"https?\.(?:get|request)|undici\.(?:request|fetch)|ky(?:\.get|\.post)?)\s*\(\s*([^,)]*)")
_JS_FILE = R(r"\b(?:readFile|readFileSync|createReadStream|sendFile|readdir|unlink|writeFile|rmSync)\s*\((.*)$")
_JS_REDIR = R(r"\bredirect\s*\((.*)$")
_FIXED_HOST = R(r"\s*[`'\"]https?://[^/`'\"$]+")
_DENY_WORDS = R(r"(?i)isPrivate|ipaddr|allow-?list|allowedHosts|ALLOWED_|whitelist|dns\.lookup|isIP\(|blocklist|denylist")


_BARE_REQ = R(r"\{([^{}]*)\}\s*:\s*(?:\w+\.)?(?:Request|Req)\b")


def _src_rx(text):
    """Request-data sources, plus names a handler unpacked from its request argument."""
    bare = set()
    for m in _BARE_REQ.finditer(text):
        bare |= {n.split(":")[0].split("=")[0].strip() for n in m.group(1).split(",")} & {
            "params", "query", "body", "headers", "cookies"}
    if not bare:
        return _JS_SRC
    return R(_JS_SRC.pattern + r"|(?<![\w$.])(?:" + "|".join(sorted(bare)) + r")\.\w+")


def _js_tainted(lines, src_rx=None):
    src_rx = src_rx or _JS_SRC
    tainted, origin = set(), {}
    for _ in range(3):
        for idx, l in enumerate(lines, 1):
            m = _JS_DECL.match(l)
            if m:
                names = ([n.split(":")[-1].split("=")[0].strip() for n in m.group(1).split(",")]
                         if m.group(1) else [m.group(2)])
                rhs = m.group(3)
            else:
                m = _JS_ASSIGN.match(l)
                if not m:
                    continue
                names, rhs = [m.group(1)], m.group(2)
            if src_rx.search(rhs) or any(re.search(rf"(?<![\w$.]){re.escape(t)}\b", rhs) for t in tainted):
                for n in names:
                    if n and n not in tainted:
                        origin[n] = (idx, l.strip()[:110])
                tainted |= {n for n in names if n}
    return tainted, origin


def _origin_notes(arg, tainted, origin):
    out = []
    for t in sorted(tainted):
        if t in origin and re.search(rf"(?<![\w$]){re.escape(t)}\b", arg):
            out.append(f"'{t}' comes from request data - line {origin[t][0]}: {origin[t][1]}")
    return out


def _uses(expr, tainted, src_rx=None):
    return bool((src_rx or _JS_SRC).search(expr)) or any(re.search(rf"(?<![\w$]){re.escape(t)}\b", expr) for t in tainted)


_SQL_KW = R(r"(?i)\b(select|insert|update|delete)\b.*\b(from|into|set|where)\b")
_SQL_DYN = R(r"['\"`]\s*\+|\+\s*['\"`]|\$\{")
_SQL_SINK = R(r"\.(?:query|execute|raw|run|all)\s*\(\s*([A-Za-z_$][\w$]*)")


def js_flow(rel, text):
    lines = text.splitlines()
    src_rx = _src_rx(text)
    tainted, origin = _js_tainted(lines, src_rx)
    whole = text
    out = []
    dynsql = {}
    for l in lines:
        m = _JS_DECL.match(l)
        name, rhs = (m.group(2), m.group(3)) if m and m.group(2) else (None, None)
        if name is None:
            m = _JS_ASSIGN.match(l)
            name, rhs = (m.group(1), m.group(2)) if m else (None, None)
        if name and _SQL_KW.search(rhs) and _SQL_DYN.search(rhs):
            dynsql[name] = _uses(rhs, tainted, src_rx)
    for i, l in enumerate(lines, 1):
        if l.lstrip().startswith(("//", "*", "/*")):
            continue
        m = _JS_SSRF.search(l)
        if m and not _FIXED_HOST.match(m.group(1)) and _uses(m.group(1), tainted, src_rx):
            window = "\n".join(lines[i - 1:i + 8])
            notes = _origin_notes(m.group(1), tainted, origin)
            if not re.search(r"signal|timeout", window):
                notes.append("no timeout/abort signal on this request")
            if "redirect" not in window:
                notes.append("redirects are followed by default")
            if not re.search(r"AbortSignal|getReader|content-length|maxContentLength|maxBodyLength|\.slice\(0", whole, re.I):
                notes.append("no response-size limit visible in this file")
            notes.append("file mentions allow/deny-list terms: check them" if _DENY_WORDS.search(whole)
                         else "no host allow-list or private-IP blocking visible in this file")
            h = dict(rule="JS-SSRF", title="Outbound request to a URL taken from request data", cwe="CWE-918",
                     sev="high", line=i, tainted_hint=True)
            lead = _mk(rel, lines, h)
            lead["notes"] = notes
            out.append(lead)
            continue
        m = _SQL_SINK.search(l)
        if m and m.group(1) in dynsql:
            out.append(_mk(rel, lines, dict(rule="JS-SQL-INJECTION", title="SQL query built by string concatenation",
                                            cwe="CWE-89", sev="high", line=i, tainted_hint=dynsql[m.group(1)])))
            continue
        for rid, title, cwe, sev, rx in (
                ("JS-PATH-TRAVERSAL", "File path built from request data", "CWE-22", "medium", _JS_FILE),
                ("JS-OPEN-REDIRECT", "Redirect target from request data", "CWE-601", "low", _JS_REDIR)):
            m = rx.search(l)
            if m and _uses(m.group(1), tainted, src_rx):
                lead = _mk(rel, lines, dict(rule=rid, title=title, cwe=cwe, sev=sev, line=i, tainted_hint=True))
                lead["notes"] = _origin_notes(m.group(1), tainted, origin)
                out.append(lead)
    return out


def fingerprint(rule, rel, line_text) -> str:
    norm = re.sub(r"\s+", " ", line_text.strip())
    return hashlib.sha1(f"{rule}|{rel}|{norm}".encode()).hexdigest()[:16]


def _snippet(lines, line, before=6, after=6):
    lo, hi = max(1, line - before), min(len(lines), line + after)
    return "\n".join(f"{'>>' if i == line else '  '} {i:4d}| {lines[i-1]}" for i in range(lo, hi + 1))


def _mk(rel, lines, h, source="scanner"):
    ln = h["line"]
    text = lines[ln - 1] if 0 < ln <= len(lines) else ""
    score = SEV_W.get(h["sev"], 0) + (2 if h.get("tainted_hint") else 0)
    return dict(fp=fingerprint(h["rule"], rel, text), file=rel, line=ln, end_line=h.get("end_line", ln),
                rule=h["rule"], title=h["title"], cwe=h["cwe"], sev_hint=h["sev"],
                func=h.get("func", ""), tainted_hint=h.get("tainted_hint", False),
                snippet=_snippet(lines, ln), source=source, score=score)


_VENDOR_DIRS = ("vendor/", "third_party/", "bower_components/", "/lib/jquery", "/static/vendor", "/assets/vendor")
_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|fixtures?|mocks?)/|\.(test|spec)\.[jt]sx?$|_test\.(py|go)$|(^|/)test_[^/]*\.py$")


_LIB_NAME = re.compile(r"(?i)(^|/)(jquery|materialize|bootstrap|lodash|underscore|moment|popper|chart|highcharts|angular|"
                       r"react|vue|d3|leaflet|modernizr|datatables|select2|tinymce|ckeditor|prism|highlight|axios|three)"
                       r"(\.min)?(-?\d[\d.]*)?(\.min)?\.js$")
_LIB_HEADER = re.compile(r"(?i)@license|licensed under the|MIT License|\(c\) \d{4}.*(contributors|foundation|inc\.)")


_EXAMPLE_PATH = re.compile(r"(^|/)(examples?|samples?|demos?|docs?|fixtures?|testdata|test-data|mocks?|codefixes?|snippets?)/", re.I)


def is_example_path(rel: str) -> bool:
    return bool(_EXAMPLE_PATH.search(rel))


def is_vendored(rel: str, text: str) -> bool:
    lines = text.splitlines() or [""]
    avg = len(text) / max(len(lines), 1)
    return (rel.endswith((".min.js", ".bundle.js")) or any(d in "/" + rel for d in _VENDOR_DIRS)
            or bool(_LIB_NAME.search(rel))
            or (len(lines) > 1500 and bool(_LIB_HEADER.search("\n".join(lines[:30]))))
            or avg > 250 or max(len(l) for l in lines) > 3000)


def scan_text(rel: str, text: str, lang: str | None) -> list[dict]:
    if lang and is_vendored(rel, text):
        return []
    in_test = bool(_TEST_PATH.search(rel))
    lines = text.splitlines()
    out = []
    if lang == "py":
        try:
            sc = PyScanner(rel, text)
            sc.visit(ast.parse(text))
            out += [_mk(rel, lines, h) for h in sc.hits]
        except SyntaxError:
            pass
    if lang in ("js", "ts"):
        out += js_flow(rel, text)
    for rid, title, cwe, sev, langs, rx in RX:
        if rid == "JS-CMD-EXEC" and not re.search(r"child_process|shelljs|execa", text):
            continue                                   # otherwise it matches RegExp.exec()
        if lang in langs:
            for i, l in enumerate(lines, 1):
                if rx.search(l):
                    out.append(_mk(rel, lines, dict(rule=rid, title=title, cwe=cwe, sev=sev, line=i,
                                                    tainted_hint=False)))
    for rid, title, rx in _SECRET_PATTERNS:
        for i, l in enumerate(lines, 1):
            m = rx.search(l)
            if m and rid == "SECRET-HARDCODED":
                key, val = re.split(r"[:=]", m.group(0), 1)[0], m.group(2)
                if _PROSE_KEY.search(key) or (val.count(" ") >= 2 and not re.search(r"(?i)key|secret", key)):
                    continue                           # error messages / UI text, not credentials
                if _VERSIONISH.match(val) or in_test:
                    continue                           # '^4.0.0' dependency specs; test credentials
            if m and not _PLACEHOLDER.search(l):
                lead = _mk(rel, lines, dict(rule=rid, title=title, cwe="CWE-798",
                                            sev="high" if rid != "SECRET-HARDCODED" else "medium", line=i, tainted_hint=False))
                if rid == "SECRET-HARDCODED":          # key-looking values first, ordinary words last
                    val = m.group(2)
                    keylike = len(val) >= 12 and re.search(r"\d", val) and re.search(r"[A-Za-z]", val)
                    lead["score"] += 1 if keylike else -1
                out.append(lead)
    if in_test:
        for l in out:
            l["score"] = max(0, l["score"] - 3)
            l["notes"] = (l.get("notes") or []) + ["this file is test code - findings here rarely matter in production"]
    if is_example_path(rel):
        for l in out:
            l["score"] = max(0, l["score"] - 2)
            l["notes"] = (l.get("notes") or []) + ["this is example/sample code - check whether the same code is live elsewhere"]
    seen, uniq = set(), []
    for l in out:
        if l["fp"] not in seen:
            seen.add(l["fp"])
            uniq.append(l)
    return uniq


_FUNC_START = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|"
    r"^\s*(?:export\s+)?(?:const|let|var)\s+\w+\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::[^=]+)?=>|"
    r"^\s*(?:public|private|protected|static|async|func|fn)\b.*\{\s*$")
BRACE_LANGS = {"js", "ts", "go", "java", "php", "c", "cpp", "rs"}


def _brace_function(lines, line, cap):
    start = next((i for i in range(line - 1, max(-1, line - 250), -1) if _FUNC_START.match(lines[i])), None)
    if start is None:
        return None
    depth, seen, end = 0, False, None
    for j in range(start, min(len(lines), start + 500)):
        for ch in lines[j]:
            if ch == "{":
                depth, seen = depth + 1, True
            elif ch == "}":
                depth -= 1
        if seen and depth <= 0:
            end = j
            break
    if end is None or end < line - 1:
        return None
    body = lines[start:end + 1]
    if sum(len(x) + 1 for x in body) > cap:        # too long: keep the signature + window around the flagged line
        lo, hi = max(start + 1, line - 1 - 45), min(end, line - 1 + 45)
        body = [lines[start], "  ..."] + lines[lo:hi + 1]
    return "\n".join(body)


def enclosing_source(text: str, lang: str | None, line: int, cap: int = 3500) -> str:
    """Best context for an LLM: the whole enclosing Python function, else +-15 lines."""
    lines = text.splitlines()
    if lang == "py":
        try:
            best = None
            for n in ast.walk(ast.parse(text)):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= n.end_lineno:
                    if best is None or (n.end_lineno - n.lineno) < (best.end_lineno - best.lineno):
                        best = n
            if best:
                lo = max(1, best.lineno - len(best.decorator_list))
                return "\n".join(lines[lo - 1:best.end_lineno])[:cap]
        except SyntaxError:
            pass
    if lang in BRACE_LANGS:
        fn = _brace_function(lines, line, 6000)
        if fn:
            return fn[:6500]
    return "\n".join(lines[max(0, line - 40):line + 40])[:cap]

#!/usr/bin/env python3
"""1-Command Local Security & Hygiene Verifier (repo-wide, v1.2.1).

Static checks only. They support a narrow claim: the audited source contains none of the
prohibited constructs listed below. They do not sandbox the interpreter, prove absence of
data egress by a person, or detect every obfuscation technique.

Checks:
  1. Every .py file in the repository: stdlib-only imports, no network/process modules
     (subprocess is permitted only under tests/ and evals/), no eval/exec/__import__/compile,
     no importlib/builtins/runpy/pickle/marshal, no getattr-style lookups of builtins,
     no os.system/os.popen/os.exec*/os.spawn* calls.
  2. core/*.py: every json.loads and json.load call uses parse_float=Decimal (core/intake_guardrail.py must
     contain one).
     core/csv_ingest.py, core/draft_verifier.py and core/mcp_server.py may not write files: no tempfile or
     shutil, sqlite3, shelve or dbm imports, no logging FileHandler (any class whose name ends in FileHandler)
     and no basicConfig(filename=...), no os.open/os.write/os.writev/os.pwrite/os.fdopen, no open() or Path.open()
     in a write/append/exclusive/update mode (or a non-literal mode), and no write_text, write_bytes, mkdir,
     touch, unlink, rmdir, rename, symlink_to or hardlink_to calls. An aliased "import os as x" is not tracked.
  3. core/intake_record.schema.json parses, declares Draft 2020-12, and its property list matches
     ALLOWED_TOP_LEVEL_FIELDS in core/intake_guardrail.py.
  4. skills/*/SKILL.md: exactly the allowed frontmatter fields, name matches the directory,
     description within limits, no angle brackets, no allowed-tools, under 200 lines.
  5. mcp/: the security manifest and the client config example exist, parse, and state the zero-network,
     confinement, and approval facts the code relies on.
  6. docs/: index.html carries the exact Content-Security-Policy meta tag (connect-src 'none'), no inline
     <script> or <style>, no inline on* handlers or style attributes, no external script/link/img references;
     docs/*.js bans network and worker primitives, eval, new Function, innerHTML, outerHTML,
     insertAdjacentHTML, document.write, dynamic import and http(s) URLs; docs/*.css bans @import and
     external URLs; docs/*.svg must be ASCII with no script or foreignObject element, no on* attribute, no
     javascript: URI, no non-fragment href, no entity declaration, and no http(s) URL other than the single
     standard SVG namespace declaration. A source check, not a browser sandbox.
  7. All text files: UTF-8 without BOM, LF endings, ASCII only; Markdown: a Table of Contents in
     the first 30 lines when longer than 100 lines; JSON files parse.
  8. docs/styles.css: every container that hydration fills keeps a reserved min-height in its base rule,
     and no media-query override of that min-height comes before the base rule (it would never apply).
  9. .github/workflows/*.yml: no backslash before an expression opener, and every needs.JOB.outputs.KEY
     reference names a job and a key that job declares. A line-based check, not a YAML parser.
"""

from __future__ import annotations

import ast
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys

NETWORK_MODULES = {
    "socket", "http", "urllib", "ssl", "ftplib", "smtplib", "poplib", "imaplib", "telnetlib",
    "xmlrpc", "asyncio", "multiprocessing", "ctypes", "webbrowser", "requests", "httpx",
    "aiohttp", "anthropic", "openai", "socketserver", "wsgiref",
}
PROCESS_MODULES = {"subprocess"}
OBFUSCATION_MODULES = {"importlib", "builtins", "runpy", "pickle", "marshal"}
BANNED_CALLS = {"eval", "exec", "__import__", "compile"}
LOOKUP_CALLS = {"getattr", "setattr", "delattr"}
SENSITIVE_NAMES = {"__builtins__", "__import__", "eval", "exec", "compile", "builtins", "importlib"}
OS_BANNED_ATTRS = {"system", "popen", "startfile", "fork", "forkpty", "kill"}
SUBPROCESS_ALLOWED_DIRS = ("tests", "evals")
STDLIB = set(getattr(sys, "stdlib_module_names", ()))
LOCAL_MODULES = {"intake_guardrail", "safety_check", "draft_verifier", "csv_ingest", "test_mcp_server"}
SKIP_DIRS = {".git", "__pycache__"}
SKILL_FIELDS = {"name", "description", "license", "compatibility", "metadata"}


def repo_files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file() and not (set(p.relative_to(root).parts) & SKIP_DIRS) and p.suffix != ".pyc")


def subprocess_allowed(path: Path, root: Path) -> bool:
    parts = path.relative_to(root).parts
    return bool(parts) and parts[0] in SUBPROCESS_ALLOWED_DIRS


def audit_python(path: Path, root: Path) -> list[str]:
    rel = path.relative_to(root).as_posix()
    errors: list[str] = []
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
    except SyntaxError as exc:
        return [f"{rel}: syntax error ({exc.msg})"]

    def check_module(name: str) -> None:
        top = name.split(".")[0]
        if top in NETWORK_MODULES:
            errors.append(f"{rel}: banned network import '{top}'")
        elif top in PROCESS_MODULES and not subprocess_allowed(path, root):
            errors.append(f"{rel}: banned process import '{top}' (allowed only under tests/ and evals/)")
        elif top in OBFUSCATION_MODULES:
            errors.append(f"{rel}: banned obfuscation-capable import '{top}'")
        elif STDLIB and top not in STDLIB and top not in LOCAL_MODULES:
            errors.append(f"{rel}: non-stdlib import '{top}'")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                check_module(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                errors.append(f"{rel}: relative import forbidden for standalone portability")
            elif node.module:
                check_module(node.module)
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in BANNED_CALLS:
                errors.append(f"{rel}: banned dynamic call '{func.id}'")
            if isinstance(func, ast.Name) and func.id in LOOKUP_CALLS:
                for arg in node.args:
                    if (isinstance(arg, ast.Name) and arg.id in SENSITIVE_NAMES) or (
                        isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value in SENSITIVE_NAMES
                    ):
                        errors.append(f"{rel}: obfuscated builtin lookup via {func.id}()")
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os":
                if func.attr in OS_BANNED_ATTRS or func.attr.startswith(("exec", "spawn")):
                    errors.append(f"{rel}: banned os process call 'os.{func.attr}'")
        elif isinstance(node, ast.Attribute) and node.attr in {"__builtins__", "__import__"}:
            errors.append(f"{rel}: banned attribute access '{node.attr}'")
        elif isinstance(node, ast.Name) and node.id == "__builtins__":
            errors.append(f"{rel}: banned name '__builtins__'")
    return errors


def audit_decimal_parse(path: Path, root: Path, require_call: bool = True) -> list[str]:
    rel = path.relative_to(root).as_posix()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    loads_calls = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("loads", "load")
    ]
    if not loads_calls:
        return [f"{rel}: no json.loads call found"] if require_call else []
    errors = []
    for call in loads_calls:
        ok = any(
            kw.arg == "parse_float" and isinstance(kw.value, ast.Name) and kw.value.id == "Decimal"
            for kw in call.keywords
        )
        if not ok:
            errors.append(f"{rel}: json.{call.func.attr} at line {call.lineno} missing parse_float=Decimal")
    return errors


NO_WRITE_FILES = ("core/csv_ingest.py", "core/draft_verifier.py", "core/mcp_server.py")
NO_WRITE_MODULES = {"tempfile", "shutil", "sqlite3", "shelve", "dbm"}
NO_WRITE_OS_ATTRS = {"open", "write", "writev", "pwrite", "fdopen"}
NO_WRITE_ATTRS = {"write_text", "write_bytes", "mkdir", "touch", "unlink", "rmdir", "rename", "symlink_to", "hardlink_to"}


def audit_no_disk_write(path: Path, root: Path) -> list[str]:
    rel = path.relative_to(root).as_posix()
    errors: list[str] = []
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
    except SyntaxError as exc:
        return [f"{rel}: syntax error ({exc.msg})"]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in NO_WRITE_MODULES:
                    errors.append(f"{rel}: banned file-writing import '{alias.name}'")
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in NO_WRITE_MODULES:
            errors.append(f"{rel}: banned file-writing import '{node.module}'")
        elif isinstance(node, ast.ImportFrom) and (
            (node.module == "os" and any(a.name in NO_WRITE_OS_ATTRS for a in node.names))
            or any(a.name.endswith("FileHandler") for a in node.names)
        ):
            errors.append(f"{rel}: banned file-writing import from '{node.module}'")
        elif isinstance(node, ast.Attribute) and node.attr.endswith("FileHandler"):
            errors.append(f"{rel}: banned logging file handler '{node.attr}'")
        elif isinstance(node, ast.Name) and node.id.endswith("FileHandler"):
            errors.append(f"{rel}: banned logging file handler '{node.id}'")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os" and func.attr in NO_WRITE_OS_ATTRS:
                errors.append(f"{rel}: banned file-writing call 'os.{func.attr}'")
            if isinstance(func, ast.Attribute) and func.attr == "basicConfig" and any(kw.arg == "filename" for kw in node.keywords):
                errors.append(f"{rel}: banned logging file output via basicConfig(filename=...)")
            if isinstance(func, ast.Attribute) and func.attr in NO_WRITE_ATTRS:
                errors.append(f"{rel}: banned file-writing call '{func.attr}'")
            is_open = (isinstance(func, ast.Name) and func.id == "open") or (isinstance(func, ast.Attribute) and func.attr == "open")
            if is_open:
                mode = node.args[0 if isinstance(func, ast.Attribute) else 1] if len(node.args) > (0 if isinstance(func, ast.Attribute) else 1) else None
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode = kw.value
                if mode is not None:
                    if not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)) or set(mode.value) & set("wax+"):
                        errors.append(f"{rel}: open() with a write or non-literal mode")
    return errors


def declared_fields(path: Path) -> list[str] | None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ALLOWED_TOP_LEVEL_FIELDS" for t in node.targets):
            try:
                return list(ast.literal_eval(node.value))
            except (ValueError, SyntaxError):
                return None
    return None


def audit_schema(root: Path) -> list[str]:
    schema_path = root / "core" / "intake_record.schema.json"
    if not schema_path.exists():
        return ["core/intake_record.schema.json: missing"]
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"core/intake_record.schema.json: invalid JSON ({exc.msg})"]
    errors = []
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        errors.append("core/intake_record.schema.json: must declare Draft 2020-12 $schema")
    if schema.get("additionalProperties") is not False:
        errors.append("core/intake_record.schema.json: additionalProperties must be false (documentation contract)")
    code_fields = declared_fields(root / "core" / "intake_guardrail.py")
    if code_fields is None:
        errors.append("core/intake_guardrail.py: ALLOWED_TOP_LEVEL_FIELDS not found or not a literal")
    elif sorted(code_fields) != sorted(schema.get("properties", {})):
        errors.append("core/intake_record.schema.json: properties do not match ALLOWED_TOP_LEVEL_FIELDS")
    return errors


def parse_frontmatter(text: str) -> tuple[dict, list[str]]:
    errors: list[str] = []
    lines = text.split("\n")
    if not lines or lines[0] != "---":
        return {}, ["must start with '---'"]
    try:
        end = lines.index("---", 1)
    except ValueError:
        return {}, ["unterminated frontmatter"]
    fields: dict = {}
    i = 1
    while i < end:
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith((" ", "\t")) or ":" not in line:
            errors.append(f"malformed frontmatter line {i + 1}")
            i += 1
            continue
        key, rest = line.split(":", 1)
        key, rest = key.strip(), rest.strip()
        if key == "metadata":
            meta = {}
            i += 1
            while i < end and (lines[i].startswith("  ") or not lines[i].strip()):
                if lines[i].strip():
                    mk, _, mv = lines[i].strip().partition(":")
                    mv = mv.strip()
                    if not (len(mv) >= 2 and mv[0] == '"' and mv[-1] == '"'):
                        errors.append(f"metadata value for {mk.strip()!r} must be a double-quoted string")
                    meta[mk.strip()] = mv.strip('"')
                i += 1
            fields["metadata"] = meta
            continue
        fields[key] = rest.strip('"')
        i += 1
    return fields, errors


def audit_skills(root: Path) -> list[str]:
    errors: list[str] = []
    skills_dir = root / "skills"
    if not skills_dir.is_dir():
        return ["skills/: missing"]
    for sdir in sorted(d for d in skills_dir.iterdir() if d.is_dir()):
        md = sdir / "SKILL.md"
        rel = md.relative_to(root).as_posix()
        if not md.exists():
            errors.append(f"{rel}: missing")
            continue
        text = md.read_text(encoding="utf-8")
        if len(text.splitlines()) >= 200:
            errors.append(f"{rel}: must be under 200 lines")
        fields, fm_errors = parse_frontmatter(text)
        errors.extend(f"{rel}: {e}" for e in fm_errors)
        unexpected = set(fields) - SKILL_FIELDS
        if unexpected:
            errors.append(f"{rel}: unexpected frontmatter fields {sorted(unexpected)}")
        if "allowed-tools" in fields:
            errors.append(f"{rel}: experimental allowed-tools is not permitted")
        name = fields.get("name", "")
        if name != sdir.name or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name) or len(name) > 64:
            errors.append(f"{rel}: name must equal the directory name and be lowercase-hyphen, at most 64 chars")
        desc = fields.get("description", "")
        if not desc or len(desc) > 1024 or "<" in desc or ">" in desc:
            errors.append(f"{rel}: description must be 1-1024 chars with no angle brackets")
        if fields.get("license") != "Apache-2.0":
            errors.append(f"{rel}: license must be Apache-2.0")
        compat = fields.get("compatibility", "")
        if not compat or len(compat) > 500:
            errors.append(f"{rel}: compatibility must be 1-500 chars")
        if not isinstance(fields.get("metadata"), dict) or not fields["metadata"]:
            errors.append(f"{rel}: metadata must be a non-empty flat string map")
    return errors


def audit_mcp(root: Path) -> list[str]:
    errors: list[str] = []
    docs = {}
    for name in ("mcp-security-manifest.json", "claude_desktop_config.example.json"):
        path = root / "mcp" / name
        if not path.exists():
            errors.append(f"mcp/{name}: missing")
            continue
        try:
            docs[name] = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"mcp/{name}: invalid JSON ({exc.msg})")
    manifest = docs.get("mcp-security-manifest.json")
    if isinstance(manifest, dict):
        posture = manifest.get("runtime_posture", {})
        if posture.get("network_imports_allowed") is not False or posture.get("third_party_dependencies") != []:
            errors.append("mcp/mcp-security-manifest.json: runtime_posture must declare zero network imports and zero dependencies")
        if "--allowed-dir" not in json.dumps(manifest.get("launch", {})):
            errors.append("mcp/mcp-security-manifest.json: launch must show --allowed-dir")
        names = sorted(t.get("name", "") for t in manifest.get("tools", []) if isinstance(t, dict))
        if names != ["run_queue_sensor_digest", "triage_intake_record", "verify_draft_egress"] or manifest.get("tool_count") != 3:
            errors.append("mcp/mcp-security-manifest.json: tools must list exactly the three server tools and tool_count 3")
        if not manifest.get("approval_prerequisites"):
            errors.append("mcp/mcp-security-manifest.json: approval_prerequisites must not be empty")
    config = docs.get("claude_desktop_config.example.json")
    if isinstance(config, dict):
        servers = config.get("mcpServers", {})
        entry = next(iter(servers.values()), {}) if isinstance(servers, dict) and servers else {}
        if not entry or "--allowed-dir" not in entry.get("args", []) or "INTAKE_ANON_SALT" not in entry.get("env", {}):
            errors.append("mcp/claude_desktop_config.example.json: must show --allowed-dir and INTAKE_ANON_SALT placeholders")
    return errors


DOCS_CSP = (
    "default-src 'self'; connect-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'none'; form-action 'none'"
)
DOCS_JS_BANNED = (
    (re.compile(r"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts|SharedWorker|Worker)\b"), "network or worker primitive"),
    (re.compile(r"\b(?:eval|innerHTML|outerHTML|insertAdjacentHTML)\b"), "dynamic code or markup injection"),
    (re.compile(r"\bnew\s+Function\b|\bFunction\s*\("), "Function constructor"),
    (re.compile(r"\bdocument\s*\.\s*write(?:ln)?\b"), "document.write"),
    (re.compile(r"\bimport\s*\("), "dynamic import"),
    (re.compile(r"https?://", re.IGNORECASE), "external URL"),
)
DOCS_CSS_BANNED = (
    (re.compile(r"@import\b", re.IGNORECASE), "CSS @import"),
    (re.compile(r"https?://", re.IGNORECASE), "external URL"),
    (re.compile(r"url\(\s*['\"]?\s*//"), "protocol-relative url()"),
)
DOCS_SVG_NAMESPACE = re.compile(r'\sxmlns="http://www\.w3\.org/2000/svg"')
DOCS_SVG_BANNED = (
    (re.compile(r"<\s*script\b", re.IGNORECASE), "script element"),
    (re.compile(r"<\s*foreignObject\b", re.IGNORECASE), "foreignObject element"),
    (re.compile(r"[\s\"']on[a-z]+\s*=", re.IGNORECASE), "inline event handler attribute"),
    (re.compile(r"javascript\s*:", re.IGNORECASE), "javascript: URI"),
    (re.compile(r"https?://", re.IGNORECASE), "external URL"),
    (re.compile(r"href\s*=\s*(?:\"(?!#)|'(?!#)|(?![\"'#]))", re.IGNORECASE), "non-fragment href"),
    (re.compile(r"<!ENTITY\b", re.IGNORECASE), "entity declaration"),
)
_EXTERNAL_REF = re.compile(r"^\s*(?:[a-zA-Z][a-zA-Z0-9+.\-]*:|//)")


class _DocsHtmlAudit(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.csp: list[str] = []
        self.errors: list[str] = []
        self.scripts = 0
        self._in_script = False
        self._in_style = False

    def _external(self, tag: str, attr: str, value: str | None, allow_data: bool = False) -> None:
        if value is None:
            return
        if allow_data and value.strip().lower().startswith("data:"):
            return
        if _EXTERNAL_REF.match(value):
            self.errors.append("external %s %s reference" % (tag, attr))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        names = {k.lower(): v for k, v in attrs}
        for key in names:
            if key.startswith("on"):
                self.errors.append("inline event handler %s on <%s>" % (key, tag))
        if "style" in names:
            self.errors.append("inline style attribute on <%s>" % tag)
        if tag == "meta" and (names.get("http-equiv") or "").strip().lower() == "content-security-policy":
            self.csp.append(names.get("content") or "")
        elif tag == "script":
            self.scripts += 1
            self._in_script = True
            if names.get("src") is None:
                self.errors.append("inline <script> block")
            else:
                self._external("script", "src", names.get("src"))
        elif tag == "link":
            self._external("link", "href", names.get("href"))
        elif tag == "img":
            self._external("img", "src", names.get("src"), allow_data=True)
        elif tag == "style":
            self._in_style = True
            self.errors.append("inline <style> block")
        elif tag in ("iframe", "frame", "object", "embed", "base", "form"):
            self.errors.append("banned <%s> element" % tag)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False

    def handle_data(self, data: str) -> None:
        if self._in_script and data.strip():
            self.errors.append("inline <script> block")


def audit_docs(root: Path) -> list[str]:
    """Static audit of docs/: exact CSP, no inline or external code, no network primitives. Source check only."""
    docs = root / "docs"
    if not docs.is_dir():
        return []
    errors: list[str] = []
    index = docs / "index.html"
    if not index.is_file():
        return ["docs/index.html: missing"]
    try:
        text = index.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ["docs/index.html: unreadable"]
    parser = _DocsHtmlAudit()
    parser.feed(text)
    parser.close()
    if len(parser.csp) != 1:
        errors.append("docs/index.html: expected exactly one Content-Security-Policy meta tag, found %d" % len(parser.csp))
    elif parser.csp[0] != DOCS_CSP:
        errors.append("docs/index.html: Content-Security-Policy differs from the required exact policy")
    if parser.scripts == 0:
        errors.append("docs/index.html: no external script reference found")
    for message in sorted(set(parser.errors)):
        errors.append("docs/index.html: " + message)
    for path in sorted(docs.glob("*.js")):
        body = path.read_text(encoding="utf-8")
        for pattern, label in DOCS_JS_BANNED:
            if pattern.search(body):
                errors.append("docs/%s: banned %s" % (path.name, label))
    for path in sorted(docs.glob("*.css")):
        body = path.read_text(encoding="utf-8")
        for pattern, label in DOCS_CSS_BANNED:
            if pattern.search(body):
                errors.append("docs/%s: banned %s" % (path.name, label))
    for path in sorted(docs.glob("*.svg")):
        try:
            body = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            errors.append("docs/%s: unreadable" % path.name)
            continue
        if not body.isascii():
            errors.append("docs/%s: non-ASCII characters" % path.name)
        body = DOCS_SVG_NAMESPACE.sub("", body, count=1)
        for pattern, label in DOCS_SVG_BANNED:
            if pattern.search(body):
                errors.append("docs/%s: banned %s" % (path.name, label))
    return errors


RESERVED_HEIGHT_SELECTORS = (".presets", ".pipe", "#pipe-sum", ".tablewrap", ".payload", ".term-bytes", "#o-reason")
_CSS_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


def _css_rules(text: str) -> list[dict]:
    """Flatten a stylesheet into rules in source order. Each rule records its selectors, declarations and media prelude."""
    text = _CSS_COMMENT.sub("", text)
    rules: list[dict] = []

    def read_blocks(chunk: str, media: str | None) -> None:
        pos = 0
        while pos < len(chunk):
            brace = chunk.find("{", pos)
            if brace < 0:
                return
            prelude = chunk[pos:brace].strip()
            depth, end = 1, brace + 1
            while end < len(chunk) and depth:
                depth += {"{": 1, "}": -1}.get(chunk[end], 0)
                end += 1
            body = chunk[brace + 1:end - 1]
            if prelude.startswith("@media"):
                read_blocks(body, prelude)
            elif not prelude.startswith("@"):
                decls = {}
                for part in body.split(";"):
                    if ":" in part:
                        key, value = part.split(":", 1)
                        decls[key.strip().lower()] = value.strip()
                rules.append({"order": len(rules), "media": media, "selectors": [p.strip() for p in prelude.split(",")], "decls": decls})
            pos = end

    read_blocks(text, None)
    return rules


def audit_css_reservations(root: Path) -> list[str]:
    """Reserved heights must exist in a base rule, and no media override of them may precede that rule."""
    path = root / "docs" / "styles.css"
    if not path.is_file():
        return []
    try:
        rules = _css_rules(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return ["docs/styles.css: unreadable"]
    errors: list[str] = []
    for selector in RESERVED_HEIGHT_SELECTORS:
        base = [r["order"] for r in rules if r["media"] is None and selector in r["selectors"] and "min-height" in r["decls"]]
        if not base:
            errors.append("docs/styles.css: %s has no base min-height reservation" % selector)
            continue
        for r in rules:
            if r["media"] is not None and selector in r["selectors"] and "min-height" in r["decls"] and r["order"] < max(base):
                errors.append("docs/styles.css: %s min-height in %s comes before its base rule and never applies" % (selector, r["media"]))
    return errors


_WF_JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
_WF_NEEDS_REF = re.compile(r"needs\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)")
_WF_BACKSLASH_OPENER = re.compile(r"\\\$\{\{")


def audit_workflows(root: Path) -> list[str]:
    """Static check of workflow files: no backslash before an expression opener, needs outputs are declared."""
    folder = root / ".github" / "workflows"
    if not folder.is_dir():
        return []
    errors: list[str] = []
    for path in sorted(list(folder.glob("*.yml")) + list(folder.glob("*.yaml"))):
        rel = path.relative_to(root).as_posix()
        try:
            lines = path.read_text(encoding="utf-8").split("\n")
        except (OSError, UnicodeDecodeError):
            errors.append("%s: unreadable" % rel)
            continue
        outputs: dict[str, set] = {}
        job, in_jobs, in_outputs = None, False, False
        for line in lines:
            if re.match(r"^jobs:\s*$", line):
                in_jobs, job, in_outputs = True, None, False
                continue
            if in_jobs and re.match(r"^\S", line):
                in_jobs = False
            match = _WF_JOB.match(line) if in_jobs else None
            if match:
                job, in_outputs = match.group(1), False
                outputs[job] = set()
                continue
            if job and re.match(r"^    outputs:\s*$", line):
                in_outputs = True
                continue
            if job and in_outputs:
                key = re.match(r"^      ([A-Za-z0-9_-]+):", line)
                if key:
                    outputs[job].add(key.group(1))
                    continue
                if line.strip():
                    in_outputs = False
        for number, line in enumerate(lines, 1):
            if _WF_BACKSLASH_OPENER.search(line):
                errors.append("%s:%d: backslash before expression opener" % (rel, number))
            for ref_job, ref_key in _WF_NEEDS_REF.findall(line):
                if ref_job not in outputs:
                    errors.append("%s:%d: needs.%s refers to no job in this file" % (rel, number, ref_job))
                elif ref_key not in outputs[ref_job]:
                    errors.append("%s:%d: job %s declares no output %s" % (rel, number, ref_job, ref_key))
    return errors


def check_text_hygiene(root: Path) -> tuple[int, list[str]]:
    checked = 0
    errors: list[str] = []
    for path in repo_files(root):
        raw = path.read_bytes()
        checked += 1
        rel = path.relative_to(root).as_posix()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: UTF-8 BOM detected")
        if b"\r" in raw:
            errors.append(f"{rel}: CRLF/CR detected (LF required)")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{rel}: invalid UTF-8 ({exc})")
            continue
        if not text.isascii():
            errors.append(f"{rel}: non-ASCII characters detected")
        if path.suffix == ".md":
            lines = text.splitlines()
            if len(lines) > 100 and "## Table of Contents" not in "\n".join(lines[:30]):
                errors.append(f"{rel}: >100 lines without '## Table of Contents' in first 30 lines")
        if path.suffix == ".json":
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                errors.append(f"{rel}: invalid JSON ({exc.msg})")
    return checked, errors


def main() -> int:
    root = Path(__file__).resolve().parent
    errors: list[str] = []
    py_files = [p for p in repo_files(root) if p.suffix == ".py"]
    for path in py_files:
        errors.extend(audit_python(path, root))
    guardrail = root / "core" / "intake_guardrail.py"
    if not guardrail.exists():
        errors.append("core/intake_guardrail.py: missing")
    for core_file in sorted((root / "core").glob("*.py")):
        errors.extend(audit_decimal_parse(core_file, root, require_call=core_file.name == "intake_guardrail.py"))
    for rel_name in NO_WRITE_FILES:
        target = root / rel_name
        if target.exists():
            errors.extend(audit_no_disk_write(target, root))
    errors.extend(audit_schema(root))
    errors.extend(audit_mcp(root))
    errors.extend(audit_skills(root))
    errors.extend(audit_docs(root))
    errors.extend(audit_css_reservations(root))
    errors.extend(audit_workflows(root))
    checked, hygiene = check_text_hygiene(root)
    errors.extend(hygiene)
    report = {
        "status": "PASS" if not errors else "FAIL",
        "files_checked": checked,
        "python_files_audited": [p.relative_to(root).as_posix() for p in py_files],
        "offline_zero_network_verified": not any("banned" in e or "non-stdlib" in e for e in errors),
        "error_count": len(errors),
        "errors": errors,
    }
    print(json.dumps(report, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())

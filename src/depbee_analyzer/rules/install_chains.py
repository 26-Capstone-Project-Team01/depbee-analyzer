"""Review-only install-chain predicates for exact old/new package diffs.

The caller supplies verified old/new file maps plus an exact changed-path set.
The changed-path set may include an oversized file omitted from file maps; this
lets us verify a new second-stage artifact exists without parsing its bytes.
Package code is never imported or executed.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import PurePosixPath
import re
import shlex
from typing import Mapping

HOOKS = ("preinstall", "install", "postinstall")
JS_PATH = re.compile(r"(?:\./)?[A-Za-z0-9_./-]+\.(?:js|cjs|mjs)\Z", re.I)
PROCESS_MODULE = re.compile(r"\b(?:require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)|from\s*['\"](?:node:)?child_process['\"])", re.I)
PROCESS_CALL = re.compile(r"\b(?:execFileSync|spawnSync|execSync|execFile|spawn|exec)\s*\(")
STAGE_EXT = {".js", ".cjs", ".mjs", ".node", ".dll", ".exe", ".so", ".dylib", ".wasm"}
BASE64_ASSIGN = re.compile(r"\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*(['\"])([A-Za-z0-9+/=]{512,})\2")
WRITE_DECODE = re.compile(r"\bwriteFileSync\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*Buffer\.from\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*['\"]base64['\"]\s*\)", re.I)
SHELL_LAUNCH = re.compile(r"\b(?:execFileSync|spawnSync|execSync|execFile|spawn|exec)\s*\(")
NATIVE_LAUNCH = re.compile(r"\brequire\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)\s*(?:\.\s*(?:spawn|execFile|exec)|\[\s*['\"](?:spawn|execFile|exec)['\"]\s*\])\s*\(\s*['\"](?:rundll32|regsvr32|msiexec)['\"]", re.I)
DIRECT_HTTP_GET = re.compile(r"\brequire\s*\(\s*['\"](?:node:)?https?['\"]\s*\)\s*\.\s*get\s*\(", re.I)
ALIAS_HTTP_GET = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*get\s*\(")
HTTP_REQUIRE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['\"](?:node:)?https?['\"]\s*\)", re.I)
HTTP_IMPORT = re.compile(r"\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['\"](?:node:)?https?['\"]", re.I)
FOR_AWAIT = re.compile(r"\bfor\s+await\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+of\s+([A-Za-z_$][\w$]*)\s*\)")
ON_DATA = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*on\s*\(\s*['\"]data['\"]\s*,\s*(?:\(\s*)?([A-Za-z_$][\w$]*)\s*(?:\))?\s*=>")
DYNAMIC_EXEC = re.compile(r"\b(?:eval|(?:new\s+)?Function)\s*\(")
RULES = (
    "R_install_second_stage_process",
    "R_install_encoded_file_exec",
    "R_install_native_loader",
    "R_install_remote_code_exec",
)


def _mask_js(source: str, *, strings: bool = False) -> str:
    """Mask comments and optionally strings without changing source offsets.

    This is a bounded lexical filter, not a JavaScript parser. Template
    interpolation is deliberately not interpreted.
    """
    out = list(source)
    index = 0
    quote = None
    escaped = False
    while index < len(source):
        char = source[index]
        if quote is not None:
            if strings and char != "\n":
                out[index] = " "
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in ("'", '"', "`"):
            quote = char
            if strings:
                out[index] = " "
            index += 1
            continue
        if source.startswith("//", index):
            end = source.find("\n", index)
            end = len(source) if end < 0 else end
            out[index:end] = " " * (end - index)
            index = end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            end = len(source) if end < 0 else end + 2
            for cursor in range(index, end):
                if source[cursor] != "\n":
                    out[cursor] = " "
            index = end
            continue
        index += 1
    return "".join(out)


def _line_ending_only(old: bytes | None, new: bytes | None) -> bool:
    """Ignore a pure CRLF/LF edit only when no JS literal can span lines."""
    if old is None or new is None or old == new:
        return False
    if old.replace(b"\r\n", b"\n") != new.replace(b"\r\n", b"\n"):
        return False
    # Template literals and escaped newlines can encode line endings as data.
    return b"`" not in old + new and b"\\\r\n" not in old + new and b"\\\n" not in old + new


def _pkg(files: Mapping[str, bytes]) -> dict | None:
    try:
        value = json.loads(files["package.json"])
        return value if isinstance(value, dict) else None
    except (KeyError, UnicodeError, ValueError):
        return None


def _hooks(pkg: dict) -> dict[str, str]:
    value = pkg.get("scripts")
    if not isinstance(value, dict):
        return {}
    return {hook: value[hook] for hook in HOOKS if isinstance(value.get(hook), str)}


def _hook_js_refs(command: str) -> tuple[str, ...]:
    """Resolve direct Node/Bun shell commands, not text echoed by a hook."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        return ()
    refs = []
    segment = []
    for token in [*tokens, ";"]:
        if token not in {";", "&&", "||", "|", "&"}:
            segment.append(token)
            continue
        args = list(segment)
        segment.clear()
        if args and args[0] in {"env", "cross-env"}:
            args.pop(0)
        while args and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", args[0]):
            args.pop(0)
        if not args or args[0] not in {"node", "nodejs", "bun"}:
            continue
        if args[0] == "bun" and len(args) > 1 and args[1] == "run":
            args.pop(1)
        if len(args) < 2 or not JS_PATH.fullmatch(args[1]):
            continue
        pure = PurePosixPath(args[1])
        if not pure.is_absolute() and ".." not in pure.parts:
            refs.append(pure.as_posix().removeprefix("./"))
    return tuple(dict.fromkeys(refs))


def _call_body(source: str, open_paren: int, limit: int = 4096) -> str | None:
    depth = 1
    quote = None
    escaped = False
    for pos in range(open_paren + 1, min(len(source), open_paren + limit)):
        ch = source[pos]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in "'\"`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return source[open_paren + 1:pos]
    return None


def _top_args(body: str) -> list[str]:
    """Split a call without treating commas in arrays, objects or calls as args."""
    result = []
    start = 0
    stack = []
    quote = None
    escaped = False
    pairs = {")": "(", "]": "[", "}": "{"}
    for pos, ch in enumerate(body):
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack.pop() != pairs[ch]:
                return []
        elif ch == "," and not stack:
            result.append(body[start:pos].strip())
            start = pos + 1
    if quote or stack:
        return []
    result.append(body[start:].strip())
    return result


def _execution_args(source: str):
    """Yield only command and argv expressions; never option objects."""
    executable = _mask_js(source, strings=True)
    for match in PROCESS_CALL.finditer(executable):
        body = _call_body(source, match.end() - 1)
        if body is None:
            continue
        args = _top_args(body)
        if args:
            yield args[:2] if match.group(0).startswith(("spawn", "execFile")) else args[:1]


def _assigned_stage_vars(source: str, basename: str) -> set[str]:
    """Follow up to two simple local aliases from a literal stage basename."""
    pattern = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{1,500})")
    executable = _mask_js(source, strings=True)
    assignments = [(match.group(1), match.group(2)) for match in pattern.finditer(source)
                   if executable[match.start():match.start() + 5].strip()]
    names: set[str] = set()
    for _ in range(3):
        for name, expression in assignments:
            literal = re.search(rf"['\"](?:\./)?{re.escape(basename)}['\"]", expression)
            alias = any(re.search(rf"(?<![\w$]){re.escape(old)}(?![\w$])", expression) for old in names)
            if literal or alias:
                names.add(name)
    return names


def _fold_simple_literal_addition(source: str) -> str:
    """Join bounded adjacent quoted literals; no JS evaluation or interpolation."""
    pattern = re.compile(r"(['\"])([^'\"\\\n]{1,64})\1\s*\+\s*(['\"])([^'\"\\\n]{1,64})\3")
    for _ in range(8):
        changed, count = pattern.subn(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), source)
        if not count:
            return source
        source = changed
    return source


def _encoded_file_exec(source: str) -> set[str]:
    source = _mask_js(source)
    executable = _mask_js(source, strings=True)
    encoded = {}
    for match in BASE64_ASSIGN.finditer(source):
        if not executable[match.start():match.start() + 5].strip():
            continue
        try:
            data = base64.b64decode(match.group(3), validate=True)
        except ValueError:
            continue
        if len(data) >= 384:
            encoded[match.group(1)] = hashlib.sha256(data).hexdigest()
    if not encoded or not any(executable[match.start():match.start() + 7].strip()
                              for match in PROCESS_MODULE.finditer(source)):
        return set()
    written = {match.group(1): encoded[match.group(2)]
               for match in WRITE_DECODE.finditer(source)
               if match.group(2) in encoded and executable[match.start():match.start() + 5].strip()}
    if not written:
        return set()
    executed = set()
    for args in _execution_args(source):
        command_and_argv = " ".join(args)
        executed.update(fingerprint for name, fingerprint in written.items()
                        if re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", command_and_argv))
    return executed


def _native_loader(source: str, changed_paths: set[str], present_paths: set[str]) -> bool:
    code = _fold_simple_literal_addition(_mask_js(source))
    executable = _mask_js(code, strings=True)
    for call in NATIVE_LAUNCH.finditer(code):
        if not executable[call.start():call.start() + 7].strip():
            continue
        body = _call_body(code, call.end() - 1)
        args = _top_args(body) if body is not None else []
        if len(args) < 2:
            continue
        if any(PurePosixPath(path).suffix.lower() == ".dll" and
               re.search(rf"['\"](?:\./)?{re.escape(PurePosixPath(path).name)}['\"]", args[1])
               for path in changed_paths & present_paths):
            return True
    return False


def _remote_code_exec(source: str) -> set[tuple[str, str, str, str]]:
    """Link an HTTP GET response stream to a dynamic JS call in one callback."""
    source = _mask_js(source)
    executable = _mask_js(source, strings=True)
    aliases = {
        match.group(1) for pattern in (HTTP_REQUIRE, HTTP_IMPORT)
        for match in pattern.finditer(source)
        if executable[match.start():match.start() + 6].strip()
    }
    calls = list(DIRECT_HTTP_GET.finditer(source))
    calls.extend(match for match in ALIAS_HTTP_GET.finditer(source)
                 if match.group(1) in aliases)
    flows: set[tuple[str, str, str, str]] = set()
    for call in calls:
        if not executable[call.start():call.start() + 7].strip():
            continue
        args_text = _call_body(source, call.end() - 1)
        args = _top_args(args_text) if args_text is not None else []
        while args and not args[-1]:
            args.pop()
        if len(args) < 2:
            continue
        callback = args[-1]
        header = re.match(r"\s*(?:async\s+)?(?:\(\s*([A-Za-z_$][\w$]*)\s*\)|([A-Za-z_$][\w$]*))\s*=>\s*\{", callback)
        if header is None:
            header = re.match(r"\s*(?:async\s+)?function\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{", callback)
        if header is None:
            continue
        response = next((item for item in header.groups() if item), None)
        if response is None:
            continue
        body = callback[header.end():]
        if not body.endswith("}"):
            continue
        body = body[:-1]
        code = _mask_js(body, strings=True)
        chunks = {match.group(1) for match in FOR_AWAIT.finditer(code)
                  if match.group(2) == response}
        chunks.update(match.group(2) for match in ON_DATA.finditer(body)
                      if match.group(1) == response and code[match.start():match.start() + 5].strip())
        if not chunks:
            continue
        accumulated = {match.group(1) for match in re.finditer(
            r"\b([A-Za-z_$][\w$]*)\s*\+=\s*([A-Za-z_$][\w$]*)\b", code)
            if match.group(2) in chunks}
        if not accumulated:
            continue
        for execute in DYNAMIC_EXEC.finditer(code):
            args_body = _call_body(body, execute.end() - 1)
            execute_args = _top_args(args_body) if args_body is not None else []
            if not execute_args or execute_args[-1] not in accumulated:
                continue
            if 'Function' in execute.group(0):
                close = execute.end() + len(args_body) + 1
                if not code[close:].lstrip().startswith('('):
                    continue
            flows.add((args[0].strip(), response, execute_args[-1],
                       'Function' if 'Function' in execute.group(0) else 'eval'))
    return flows


def _second_stage(source: str, changed_paths: set[str], present_paths: set[str],
                  entry_path: str) -> tuple[str, ...]:
    source = _mask_js(source)
    executable = _mask_js(source, strings=True)
    if not any(executable[match.start():match.start() + 7].strip()
               for match in PROCESS_MODULE.finditer(source)) or not PROCESS_CALL.search(executable):
        return ()
    hits = []
    executable_args = tuple(" ".join(args) for args in _execution_args(source))
    for path in sorted(changed_paths & present_paths):
        if path == entry_path:
            continue
        if PurePosixPath(path).suffix.lower() not in STAGE_EXT:
            continue
        base = PurePosixPath(path).name
        names = _assigned_stage_vars(source, base)
        if any(re.search(rf"['\"](?:\./)?{re.escape(base)}['\"]", args) or
               any(re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", args) for name in names)
               for args in executable_args):
            hits.append(path)
    return tuple(hits)


def scan_pair(old_files: Mapping[str, bytes], new_files: Mapping[str, bytes],
              *, changed_paths: set[str] | None = None,
              new_present_paths: set[str] | None = None) -> dict[str, dict]:
    old_pkg, new_pkg = _pkg(old_files), _pkg(new_files)
    if not old_pkg or not new_pkg or old_pkg.get("name") != new_pkg.get("name"):
        return {rule: {"status": "unknown", "paths": [], "reason": "package identity unavailable"}
                for rule in RULES}
    if changed_paths is None:
        changed_paths = {path for path in set(old_files) | set(new_files)
                         if old_files.get(path) != new_files.get(path)}
    # Line-ending-only edits to ordinary JS cannot introduce a new stage.
    # Keep template literals and escaped newlines, whose source text can be data.
    changed_paths = {path for path in changed_paths
                     if PurePosixPath(path).suffix.lower() not in {".js", ".cjs", ".mjs"}
                     or not _line_ending_only(old_files.get(path), new_files.get(path))}
    if new_present_paths is None:
        new_present_paths = set(new_files)
    hits: dict[str, list[str]] = {rule: [] for rule in RULES}
    unknown = False
    old_hooks, new_hooks = _hooks(old_pkg), _hooks(new_pkg)
    for hook, command in new_hooks.items():
        for ref in _hook_js_refs(command):
            data = new_files.get(ref)
            if data is None:
                unknown = True
                continue
            source = data.decode("utf-8", "replace")
            prior_source = (old_files.get(ref) or b"").decode("utf-8", "replace")
            newly_reachable = command != old_hooks.get(hook)
            for stage in _second_stage(source, changed_paths, new_present_paths, ref):
                hits["R_install_second_stage_process"].extend(("package.json", ref, stage))
            new_encoded = _encoded_file_exec(source)
            old_encoded = _encoded_file_exec(prior_source)
            if new_encoded and (newly_reachable or new_encoded - old_encoded):
                hits["R_install_encoded_file_exec"].extend(("package.json", ref))
            if _native_loader(source, changed_paths, new_present_paths):
                hits["R_install_native_loader"].extend(("package.json", ref))
            new_remote = _remote_code_exec(source)
            old_remote = _remote_code_exec(prior_source)
            if new_remote and (newly_reachable or new_remote - old_remote):
                hits["R_install_remote_code_exec"].extend(("package.json", ref))
    result = {}
    for rule in RULES:
        paths = list(dict.fromkeys(hits[rule]))
        result[rule] = {
            "status": "hit" if paths else "unknown" if unknown else "no_hit",
            "paths": paths,
            "reason": "static review candidate; package code was not executed" if paths else
                      "install entry unavailable" if unknown else "condition absent",
        }
    return result

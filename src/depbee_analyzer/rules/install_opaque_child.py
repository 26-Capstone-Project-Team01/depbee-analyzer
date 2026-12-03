#!/usr/bin/env python3
"""Review-only diff rule for a new opaque detached spawn-like install call."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import PurePosixPath
import re
import shlex
from typing import Mapping

RULE_ID = "R_install_opaque_child"
RULE_VERSION = "2026-12-03-prototype-3"
HEX_IDENT = re.compile(r"\b[A-Za-z_$][\w$]*_0x[0-9a-fA-F]{4,}\b")
CHILD_CALL = re.compile(r"\b(spawn|spawnSync|exec|execSync|execFile|execFileSync)\s*\(")
DETACHED_TRUE = re.compile(r"['\"]?detached['\"]?\s*:\s*(?:true|!!\s*\[\s*\])(?=[\s,}])")
NODE_FILE = re.compile(r"(?:^|[;&|]\s*)\bnode\s+((?:\./)?[\w./-]+\.(?:js|cjs|mjs))\b", re.I)
MAX_FILE = 8 * 1024 * 1024


@dataclass(frozen=True)
class Result:
    status: str  # hit | no_hit | unknown
    paths: tuple[str, ...] = ()
    reason: str = ""
    def json(self):
        return asdict(self)


def _pkg(files: Mapping[str, bytes]):
    data = files.get("package.json")
    if data is None:
        return None
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def _scripts(pkg: dict):
    obj = pkg.get("scripts")
    if not isinstance(obj, dict):
        return {}
    return {key: obj[key] for key in ("preinstall", "install", "postinstall")
            if isinstance(obj.get(key), str)}


def _entry_refs(pkg: dict):
    refs = set()
    ambiguous = False
    for command in _scripts(pkg).values():
        try:
            shlex.split(command)
        except ValueError:
            ambiguous = True
            continue
        for match in NODE_FILE.finditer(command):
            ref = match.group(1).removeprefix("./")
            pure = PurePosixPath(ref)
            if pure.is_absolute() or ".." in pure.parts:
                ambiguous = True
            else:
                refs.add(pure.as_posix())
    return refs, ambiguous


def _mask_js(source: str, *, strings: bool) -> str:
    """Mask comments and optionally strings, preserving offsets and line breaks."""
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


def _call_args(source: str, open_paren: int) -> list[str] | None:
    """Bounded top-level call arguments; never evaluate JavaScript."""
    parts = []
    start = open_paren + 1
    stack = [")"]
    quote = None
    escaped = False
    for pos in range(start, min(len(source), open_paren + 4096)):
        char = source[pos]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"', "`"):
            quote = char
        elif char in "([{":
            stack.append({"(": ")", "[": "]", "{": "}"}[char])
        elif char in ")]}":
            if not stack or stack.pop() != char:
                return None
            if not stack:
                parts.append(source[start:pos].strip())
                return parts
        elif char == "," and len(stack) == 1:
            parts.append(source[start:pos].strip())
            start = pos + 1
    return None


def _detached_child(source: str) -> bool:
    for match in CHILD_CALL.finditer(_mask_js(source, strings=True)):
        args = _call_args(source, match.end() - 1)
        if args is None:
            continue
        kind = match.group(1)
        option_index = 1 if kind in ("exec", "execSync") else 2
        if len(args) > option_index and DETACHED_TRUE.search(args[option_index]):
            return True
    return False


def _opaque_detached(data: bytes):
    if len(data) > MAX_FILE:
        return None
    code = data.decode("utf-8", "replace")
    # A small regex-only scanner can mistake strings/comments for executable
    # code. Keep this at review level; a later AST pass should confirm calls.
    without_comments = _mask_js(code, strings=False)
    executable = _mask_js(code, strings=True)
    lines = without_comments.splitlines()
    dense = len(without_comments.strip()) >= 2048 and (len(lines) <= 3 or max(map(len, lines), default=0) >= 2048)
    opaque = len(set(HEX_IDENT.findall(executable))) >= 5
    return dense and opaque and _detached_child(without_comments)


def scan_pair(old_files: Mapping[str, bytes], new_files: Mapping[str, bytes],
              old_skipped=(), new_skipped=()) -> Result:
    old_pkg, new_pkg = _pkg(old_files), _pkg(new_files)
    if not old_pkg or not new_pkg or not old_pkg.get("name") or old_pkg.get("name") != new_pkg.get("name"):
        return Result("unknown", reason="missing, invalid, or mismatched package.json")
    old_refs, old_ambiguous = _entry_refs(old_pkg)
    new_refs, new_ambiguous = _entry_refs(new_pkg)
    if old_ambiguous or new_ambiguous:
        return Result("unknown", reason="ambiguous lifecycle command")
    hits = []
    for ref in sorted(new_refs):
        new_code = new_files.get(ref)
        if new_code is None:
            return Result("unknown", reason=f"install entrypoint unavailable: {ref}")
        if ref in old_refs and old_files.get(ref) == new_code:
            continue
        behavior = _opaque_detached(new_code)
        if behavior is None:
            return Result("unknown", reason=f"install entrypoint exceeds 8 MiB: {ref}")
        if behavior:
            old_code = old_files.get(ref)
            # The bytes can pre-exist without being install-reachable. A newly
            # added lifecycle hook is itself a new behavior.
            if ref in old_refs and old_code is not None and _opaque_detached(old_code):
                continue
            hits.append(ref)
    if hits:
        return Result("hit", tuple(hits), "새 설치 경로의 난독화 JS에 detached 옵션을 둔 spawn/exec형 호출 추가; 함수 출처·실행 여부 미확인")
    if any(str(x).split(":", 1)[0] in new_refs | old_refs for x in (*old_skipped, *new_skipped)):
        return Result("unknown", reason="install entrypoint skipped during archive read")
    return Result("no_hit", reason="신규 설치 경로의 난독화된 분리 실행 형태 호출 미확인")

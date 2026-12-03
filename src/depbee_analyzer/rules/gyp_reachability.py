"""Static, deliberately bounded npm/node-gyp reachability checks.

GYP is Python-like input. Never import it, call ``eval``, run node-gyp, or run
package scripts here. Parsing uses Python's literal parser and AST only.
"""
from __future__ import annotations

import ast
import pathlib
import posixpath
import re
import shlex
from dataclasses import dataclass
from typing import Mapping


MAX_GYP_BYTES = 1024 * 1024
MAX_INCLUDE_DEPTH = 8
MAX_SCRIPT_DEPTH = 4
EXECUTABLES = {'node', 'nodejs', 'bun', 'python', 'python3', 'sh', 'bash'}
SCRIPT_EXTENSIONS = {'.js', '.cjs', '.mjs', '.py', '.sh'}
PROCESS_METHODS = {'system', 'popen', 'Popen', 'run', 'call', 'check_call', 'check_output'}
GYP_EXPANSION = re.compile(r'<!@?\s*\(')
GYP_HINT = re.compile(r'\b(?:node-gyp|gyp|binding\.gyp)\b', re.I)


@dataclass(frozen=True)
class GypSignal:
    source: str
    expression: str
    kind: str
    referenced_file: str | None


@dataclass(frozen=True)
class GypResult:
    status: str  # hit | no_hit | unknown
    reason: str
    paths: tuple[str, ...] = ()


def _safe_path(path: str, base: str = '') -> str | None:
    if not path or '\\' in path or '\x00' in path or '$' in path or '<' in path:
        return None
    pure = pathlib.PurePosixPath(path)
    if pure.is_absolute():
        return None
    resolved = posixpath.normpath(posixpath.join(base, path))
    return None if resolved in {'.', '..'} or resolved.startswith('../') else resolved


def _split_shell(script: str) -> list[list[str]] | None:
    try:
        lex = shlex.shlex(script, posix=True, punctuation_chars=';&|')
        lex.whitespace_split = True
        lex.commenters = ''
        tokens = list(lex)
    except ValueError:
        return None
    result: list[list[str]] = []
    current: list[str] = []
    for token in tokens:
        if token in {';', '&&', '||', '|', '&'}:
            if current:
                result.append(current)
            current = []
        else:
            current.append(token)
    if current:
        result.append(current)
    return result


def _node_gyp_directory(args: list[str], cwd: str) -> str | None:
    directory = cwd
    for index, arg in enumerate(args):
        candidate = None
        if arg in {'-C', '--directory'}:
            candidate = args[index + 1] if index + 1 < len(args) else None
        elif arg.startswith('--directory='):
            candidate = arg.split('=', 1)[1]
        elif arg.startswith('-C') and len(arg) > 2:
            candidate = arg[2:]
        if candidate is not None:
            directory = _safe_path(candidate, cwd)
            if directory is None:
                return None
    return directory


def _gyp_roots(files: Mapping[str, bytes], pkg: dict,
               present_paths: set[str] | None = None) -> tuple[set[str], bool]:
    scripts = pkg.get('scripts')
    scripts = {key: value for key, value in scripts.items() if isinstance(value, str)} if isinstance(scripts, dict) else {}
    roots: set[str] = set()
    uncertain = False
    if (not any(key in scripts for key in ('preinstall', 'install'))
            and pkg.get('gypfile') is not False
            and ('binding.gyp' in files or (present_paths is not None and 'binding.gyp' in present_paths))):
        roots.add('binding.gyp')

    def visit(name: str, depth: int, seen: set[str]) -> None:
        nonlocal uncertain
        if name not in scripts or name in seen or depth >= MAX_SCRIPT_DEPTH:
            uncertain |= depth >= MAX_SCRIPT_DEPTH and bool(GYP_HINT.search(scripts.get(name, '')))
            return
        parts = _split_shell(scripts[name])
        if parts is None:
            uncertain |= bool(GYP_HINT.search(scripts[name]))
            return
        # Shell branches depend on runtime state; do not claim a definite GYP
        # entrypoint merely because a command appears in a branch.
        if any(segment and segment[0] in {'if', 'then', 'else', 'elif', 'case', 'for', 'while', 'until'}
               for segment in parts):
            uncertain |= bool(GYP_HINT.search(scripts[name]))
            return
        cwd = ''
        for segment in parts:
            if not segment:
                continue
            command = pathlib.PurePosixPath(segment[0]).name
            if command == 'cd' and len(segment) == 2:
                next_dir = _safe_path(segment[1], cwd)
                if next_dir is None:
                    uncertain = True
                else:
                    cwd = next_dir
                continue
            if command == 'npm' and len(segment) >= 3 and segment[1] == 'run':
                if cwd:
                    uncertain = True  # The child package.json may differ.
                else:
                    visit(segment[2], depth + 1, seen | {name})
                continue
            if command in {'npx', 'pnpm', 'yarn'} and 'node-gyp' in segment[1:]:
                uncertain = True
                continue
            if command in {'npm', 'env', 'node'} and any('node-gyp' in arg for arg in segment[1:]):
                uncertain = True
                continue
            if command in {'node-gyp', 'node-gyp.cmd'}:
                args = segment[1:]
                if not any(arg in {'configure', 'rebuild'} for arg in args):
                    uncertain |= any('$' in arg or '`' in arg for arg in args)
                    continue
                directory = _node_gyp_directory(args, cwd)
                if directory is None:
                    uncertain = True
                    continue
                roots.add(_safe_path('binding.gyp', directory) or 'binding.gyp')
            elif command == 'gyp' and any(arg.endswith('.gyp') for arg in segment[1:]):
                # A separate GYP executable can accept an arbitrary input name.
                # Its availability and options are not resolved in this module.
                uncertain = True

    for entry in ('preinstall', 'install', 'postinstall'):
        visit(entry, 0, set())
    return roots, uncertain


def _literal_gyp(data: bytes) -> dict | None:
    if len(data) > MAX_GYP_BYTES:
        return None
    try:
        obj = ast.literal_eval(data.decode('utf-8'))
    except (ValueError, TypeError, SyntaxError, UnicodeError, MemoryError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _walk(obj: object):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield key, value
            yield from _walk(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _walk(value)
    elif isinstance(obj, str):
        yield None, obj


def _expansions(value: str):
    """Yield balanced <!(...) command bodies; ignore ordinary GYP comments."""
    for match in GYP_EXPANSION.finditer(value):
        start = match.end()
        depth = 1
        quote = None
        escaped = False
        for index in range(start, len(value)):
            char = value[index]
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif quote:
                if char == quote:
                    quote = None
            elif char in "'\"":
                quote = char
            elif char == '(':
                depth += 1
            elif char == ')':
                depth -= 1
                if depth == 0:
                    yield value[start:index].strip()
                    break


def _called_files(command: str, source_dir: str) -> tuple[set[str], bool]:
    parts = _split_shell(command)
    if parts is None:
        return set(), True
    references: set[str] = set()
    uncertain = False
    for words in parts:
        if not words:
            continue
        executable = pathlib.PurePosixPath(words[0]).name
        if executable not in EXECUTABLES:
            continue
        index = 1
        found = False
        while index < len(words):
            arg = words[index]
            if arg in {'-e', '--eval', '-p', '--print', '-c'}:
                break  # Inline expressions need a separate parser.
            if arg in {'-r', '--require', '--loader', '--import'}:
                index += 2
                continue
            if arg.startswith('-'):
                index += 1
                continue
            if pathlib.PurePosixPath(arg).suffix.lower() not in SCRIPT_EXTENSIONS:
                break
            path = _safe_path(arg, source_dir)
            if path:
                references.add(path)
                found = True
            break
        if not found:
            uncertain = True
    return references, uncertain


def _condition_risky(expression: str) -> bool:
    try:
        tree = ast.parse(expression, mode='eval')
    except (SyntaxError, ValueError, RecursionError):
        return False
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    for call in calls:
        if isinstance(call.func, ast.Attribute) and call.func.attr in PROCESS_METHODS:
            return True
        if isinstance(call.func, ast.Name) and call.func.id in {'exec', 'eval', '__import__'}:
            return True
    return False


def _condition_references(expression: str, source_dir: str) -> set[str]:
    try:
        tree = ast.parse(expression, mode='eval')
    except (SyntaxError, ValueError, RecursionError):
        return set()
    paths = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            references, _ = _called_files(node.value, source_dir)
            paths.update(references)
    return paths


def _signals(files: Mapping[str, bytes], roots: set[str]) -> tuple[set[GypSignal], bool]:
    result: set[GypSignal] = set()
    uncertain = False
    visited: set[tuple[str, str]] = set()

    def visit(path: str, root_dir: str, depth: int) -> None:
        nonlocal uncertain
        if (path, root_dir) in visited:
            return
        visited.add((path, root_dir))
        if depth >= MAX_INCLUDE_DEPTH or path not in files:
            uncertain = True
            return
        obj = _literal_gyp(files[path])
        if obj is None:
            uncertain = True
            return
        source_dir = str(pathlib.PurePosixPath(path).parent)
        if source_dir == '.':
            source_dir = ''
        for key, value in _walk(obj):
            if key == 'includes':
                if obj.get('skip_includes'):
                    continue
                if not isinstance(value, list):
                    uncertain = True
                    continue
                for name in value:
                    included = _safe_path(name, source_dir) if isinstance(name, str) else None
                    if included is None:
                        uncertain = True
                    else:
                        visit(included, root_dir, depth + 1)
            if key in {'conditions', 'target_conditions'} and isinstance(value, list):
                for condition in value:
                    if (isinstance(condition, list) and condition
                            and isinstance(condition[0], str) and _condition_risky(condition[0])):
                        # GYP merges included dictionaries into the build file
                        # before it evaluates conditions. Python expressions and
                        # command substitutions therefore use the root build cwd.
                        references = _condition_references(condition[0], root_dir)
                        if references:
                            for ref in references:
                                result.add(GypSignal(path, condition[0], 'condition', ref))
                        else:
                            result.add(GypSignal(path, condition[0], 'condition', None))
            if isinstance(value, str):
                for command in _expansions(value):
                    references, unresolved = _called_files(command, root_dir)
                    if unresolved:
                        # An unparsed inline runtime is relevant only when
                        # this expansion is new or becomes reachable now.
                        result.add(GypSignal(path, command, 'unresolved', None))
                    for ref in references:
                        result.add(GypSignal(path, command, 'substitution', ref))

    for root in sorted(roots):
        directory = str(pathlib.PurePosixPath(root).parent)
        visit(root, '' if directory == '.' else directory, 0)
    return result, uncertain


def scan_pair(old_files: Mapping[str, bytes], new_files: Mapping[str, bytes],
              old_pkg: dict, new_pkg: dict, *, incomplete: bool = False,
              old_present_paths: set[str] | None = None,
              new_present_paths: set[str] | None = None) -> GypResult:
    old_roots, old_uncertain = _gyp_roots(old_files, old_pkg, old_present_paths)
    new_roots, new_uncertain = _gyp_roots(new_files, new_pkg, new_present_paths)
    old_scripts = old_pkg.get('scripts')
    old_scripts = old_scripts if isinstance(old_scripts, dict) else {}
    old_implicit_possible = (old_pkg.get('gypfile') is not False
                             and not any(key in old_scripts for key in ('install', 'preinstall')))
    if incomplete and old_present_paths is None and not old_roots and new_roots and old_implicit_possible:
        old_uncertain = True
    if incomplete and new_present_paths is None and not new_roots:
        # Without an archive inventory, a size-limited root binding.gyp may
        # have disappeared from the byte map. Preserve the old conservative
        # result for these callers; an inventory lets us distinguish it from
        # an unrelated skipped C file.
        new_uncertain = True
    if not new_roots:
        if new_uncertain:
            return GypResult('unknown', '설치 명령의 GYP 입력 경로를 정적으로 확인하지 못함')
        return GypResult('no_hit', '설치 시 도달하는 node-gyp 입력 없음')
    old_signals, old_scan_unknown = _signals(old_files, old_roots)
    new_signals, new_scan_unknown = _signals(new_files, new_roots)
    hits = []
    new_unresolved = False
    old_sources = {item.source for item in old_signals}
    for signal in sorted(new_signals, key=lambda item: (item.source, item.kind, item.expression, item.referenced_file or '')):
        if signal.referenced_file and signal.referenced_file not in new_files:
            new_scan_unknown = True
            continue
        newly_reachable = signal.source not in old_sources
        changed = (signal not in old_signals or newly_reachable
                   or (signal.referenced_file is not None
                       and old_files.get(signal.referenced_file) != new_files.get(signal.referenced_file)))
        if changed:
            if signal.kind == 'unresolved':
                new_unresolved = True
            else:
                hits.append(signal)
    if hits and (old_uncertain or old_scan_unknown):
        return GypResult('unknown', '구판 GYP 경로를 확인하지 못해 새 실행 여부를 비교할 수 없음')
    if hits:
        paths = sorted({path for signal in hits for path in (signal.source, signal.referenced_file) if path})
        kinds = {item.kind for item in hits}
        reason = ('새 설치 경로의 GYP Python 조건식에 프로세스 실행 호출이 있음; 실제 조건과 동작 확인 필요'
                  if 'condition' in kinds else
                  '새 설치 경로의 GYP 명령 치환이 변경된 스크립트를 호출; 내용 확인 필요')
        return GypResult('hit', reason, tuple(paths))
    if new_unresolved or new_uncertain or new_scan_unknown or old_uncertain or old_scan_unknown:
        return GypResult('unknown', 'GYP 입력·포함 파일·참조 스크립트 일부를 정적으로 확인하지 못함')
    return GypResult('no_hit', '신규 실행 가능한 GYP 명령·조건식 미확인')

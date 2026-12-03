#!/usr/bin/env python3
"""Static npm package-pair rules, importable by product and dataset evaluator.

Pass two already verified, safely extracted package roots. Package code,
scripts, workflows, and binaries are never executed. Rule findings are not
model features and do not alter any model input schema.
"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import pathlib
import re
import shlex
from dataclasses import asdict, dataclass
from typing import Mapping
from urllib.parse import urlsplit

from . import install_opaque_child

RULESET_VERSION = '2026-12-03.2-diff-first-100-experimental'
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 80 * 1024 * 1024
CODE_EXT = {'.js', '.cjs', '.mjs', '.ts', '.tsx', '.jsx'}
RULES = (
    ('R_download_exec', 'review', '설치 명령이 명시적으로 받은 파일을 그대로 실행'),
    ('R_secret_send', 'review', '설치 경로가 자격정보를 읽어 외부로 전송'),
    ('R_install_root_wipe', 'high_evidence', '설치 훅에 루트 삭제 명령 추가'),
    ('R_new_gyp_command_exec', 'review', '변경된 패키지의 node-gyp 입력이 JS 파일을 설치 시 실행'),
    ('R_install_payload_process', 'review', '새로 도달 가능한 설치 진입 파일이 부속 파일과 프로세스 실행을 연결'),
    ('R_diff_obfuscation', 'review', '새 디코딩 결과를 동적 실행하는 코드 추가'),
    ('R_concealed_destination', 'review', '새로 숨긴 외부 URL이 네트워크·sourceUrl 입력에 연결'),
    ('R_install_opaque_child', 'review', '새 설치 훅에서 난독화된 분리 실행 형태 호출 확인'),
)
ROOT_WIPE = re.compile(r'\brm\s+-rf\s+--no-preserve-root\s+/(?=\s|;|&|[\'\"]|$)', re.I)
LINKED_EXEC = re.compile(
    r'\b(?:eval|(?:new\s+)?Function)\s*\(\s*(?:decodeURIComponent\s*\(\s*)?'
    r'(?:atob|Buffer\.from|String\.fromCharCode)\s*\([^)]{1,512}\)'
    r'(?:\.toString\s*\([^)]{0,40}\))?', re.I,
)
CHAR_CODE = re.compile(r'\bString\.fromCharCode\s*\(\s*((?:0x[\da-fA-F]+|\d+)'
                       r'(?:\s*,\s*(?:0x[\da-fA-F]+|\d+)){7,})\s*\)')
ATOB_LITERAL = re.compile(r'\batob\s*\(\s*([\'\"])([A-Za-z\d+/=]{12,4096})\1\s*\)')
BUFFER_BASE64 = re.compile(r'\bBuffer\.from\s*\(\s*([\'\"])([A-Za-z\d+/=]{12,4096})\1\s*,\s*'
                           r'([\'\"])base64\3\s*\)\.toString\s*\(\s*'
                           r'(?:[\'\"](?:utf-?8|ascii)[\'\"])?\s*\)', re.I)
NETWORK_CALL = re.compile(r'(?:\bfetch|\baxios\.(?:get|post|request)|\bhttps?\.request|'
                          r'\bhttps?\.get|\bnew\s+WebSocket)\s*\(\s*$', re.I)
SOURCE_URL = re.compile(r'\bsourceUrl\s*[:=]\s*$', re.I)
REMOTE_URL = re.compile(r'https?://(?!localhost(?=[:/]|$)|127\.0\.0\.1(?=[:/]|$)|\[::1\](?=[:/]|$))[^\s"\']+', re.I)
GYP_NODE_COMMAND = re.compile(
    r'<!(?:@)?\s*\(?\s*(?:node|nodejs)\s+(?:\./)?([A-Za-z0-9_./-]+\.(?:js|cjs|mjs))\b', re.I,
)
INSTALL_JS_REF = re.compile(
    r'\b(?:node|bun)\s+(?:run\s+)?(?:\./)?([A-Za-z0-9_./-]+\.(?:js|cjs|mjs))\b', re.I,
)
PROCESS_MODULE = re.compile(
    r'\b(?:require\s*\(\s*[\'\"](?:node:)?child_process[\'\"]\s*\)|'
    r'from\s*[\'\"](?:node:)?child_process[\'\"])', re.I,
)
PROCESS_LAUNCH = re.compile(r'\b(?:execFileSync|spawnSync|execSync|execFile|spawn|exec)\s*\(')
PAYLOAD_EXT = CODE_EXT | {'.node', '.dll', '.exe', '.so', '.dylib', '.wasm'}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    status: str  # hit | no_hit | unknown
    disposition: str  # high_evidence | review
    reason: str
    paths: tuple[str, ...] = ()
    lines: tuple[int, ...] = ()


def _text(data: bytes | None) -> str:
    return (data or b'').decode('utf-8', 'replace')


def _line(text: str, pattern: str) -> int:
    match = re.search(pattern, text, re.I)
    return text.count('\n', 0, match.start()) + 1 if match else 0


def _package(files: Mapping[str, bytes]) -> dict | None:
    try:
        obj = json.loads(_text(files.get('package.json')))
        return obj if isinstance(obj, dict) else None
    except (ValueError, TypeError):
        return None


def _install_scripts(pkg: dict) -> dict[str, str]:
    scripts = pkg.get('scripts', {})
    return {k: v for k, v in scripts.items() if k in ('preinstall', 'install', 'postinstall') and isinstance(v, str)} if isinstance(scripts, dict) else {}


def _new_gyp_command_exec(old_files: Mapping[str, bytes], new_files: Mapping[str, bytes],
                          old_pkg: dict, new_pkg: dict) -> tuple[str, ...] | None:
    """Return newly executed JS paths, or None when an entrypoint is unreadable.

    A root binding.gyp gets npm's default node-gyp install step only when
    preinstall/install do not replace it and gypfile is not false. An explicit
    node-gyp rebuild command also makes it reachable. We never run GYP.
    """
    new_gyp = new_files.get('binding.gyp')
    if new_gyp is None:
        return ()
    scripts = _install_scripts(new_pkg)
    explicit = any(re.search(r'\bnode-gyp\s+rebuild\b', script)
                   for script in scripts.values())
    implicit = ('install' not in scripts and 'preinstall' not in scripts
                and new_pkg.get('gypfile') is not False)
    if not (implicit or explicit):
        return ()
    prior_scripts = _install_scripts(old_pkg)
    prior_reachable = (
        any(re.search(r'\bnode-gyp\s+rebuild\b', script)
            for script in prior_scripts.values())
        or ('install' not in prior_scripts and 'preinstall' not in prior_scripts
            and old_pkg.get('gypfile') is not False and 'binding.gyp' in old_files)
    )
    old_commands = {match.group(0) for match in GYP_NODE_COMMAND.finditer(_text(old_files.get('binding.gyp')))}
    changed = []
    for match in GYP_NODE_COMMAND.finditer(_text(new_gyp)):
        path = pathlib.PurePosixPath(match.group(1))
        if path.is_absolute() or '..' in path.parts:
            continue
        ref = path.as_posix()
        data = new_files.get(ref)
        if data is None:
            return None
        if not prior_reachable or match.group(0) not in old_commands or old_files.get(ref) != data:
            changed.append(ref)
    return tuple(sorted(set(changed)))


def _install_payload_process(old_files: Mapping[str, bytes], new_files: Mapping[str, bytes],
                             old_pkg: dict, new_pkg: dict) -> tuple[str, ...] | None:
    """Conservative install-entry candidate; no cross-file dataflow claim."""
    old_scripts, new_scripts = _install_scripts(old_pkg), _install_scripts(new_pkg)
    hits = []
    for hook, command in new_scripts.items():
        refs = [match.group(1) for match in INSTALL_JS_REF.finditer(command)]
        for ref in refs:
            entry = pathlib.PurePosixPath(ref)
            if entry.is_absolute() or '..' in entry.parts:
                continue
            ref = entry.as_posix()
            data = new_files.get(ref)
            if data is None:
                return None
            if command == old_scripts.get(hook) and data == old_files.get(ref):
                continue
            code = _text(data)
            if not PROCESS_MODULE.search(code) or not PROCESS_LAUNCH.search(code):
                continue
            if not PROCESS_MODULE.search(_mask_js(code)) or not PROCESS_LAUNCH.search(_mask_js(code, strings=True)):
                continue
            payloads = [path for path in new_files
                        if path != ref and pathlib.PurePosixPath(path).suffix.lower() in PAYLOAD_EXT]
            for path in payloads:
                literal = pathlib.PurePosixPath(path).name
                literal_ref = re.compile(rf'[\'\"](?:\./)?{re.escape(literal)}[\'\"]')
                prior_code = _text(old_files.get(ref))
                prior_has_link = (PROCESS_MODULE.search(prior_code) and PROCESS_LAUNCH.search(prior_code)
                                  and literal_ref.search(prior_code))
                if literal_ref.search(code) and (command != old_scripts.get(hook) or not prior_has_link):
                    hits.extend(('package.json', ref, path))
                    break
    return tuple(dict.fromkeys(hits))


def _tokens(command: str) -> list[str]:
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=';&|')
        lex.whitespace_split = True
        lex.commenters = ''
        return list(lex)
    except ValueError:
        return []


def _segments(command: str) -> list[list[str]]:
    parts: list[list[str]] = []
    current: list[str] = []
    for token in _tokens(command):
        if token in ('&&', ';', '||', '|', '&'):
            if current: parts.append(current)
            current = []
        else:
            current.append(token)
    if current: parts.append(current)
    return parts


def _download_output(segment: list[str]) -> str | None:
    if not segment or pathlib.PurePosixPath(segment[0]).name not in ('curl', 'wget'):
        return None
    cmd = pathlib.PurePosixPath(segment[0]).name
    if not any(token.startswith(('http://', 'https://')) for token in segment):
        return None
    options = ('-o', '--output') if cmd == 'curl' else ('-O', '--output-document')
    for i, token in enumerate(segment):
        if token in options and i + 1 < len(segment):
            return segment[i + 1]
        if token.startswith('--output=' if cmd == 'curl' else '--output-document='):
            return token.split('=', 1)[1]
    return None


def _same_path(left: str, right: str) -> bool:
    return left.removeprefix('./') == right.removeprefix('./')


def _executes(segment: list[str], downloaded: str) -> bool:
    if not segment: return False
    cmd = pathlib.PurePosixPath(segment[0]).name
    if cmd in ('sh', 'bash', 'node', 'python', 'python3', 'bun'):
        return any(_same_path(token, downloaded) for token in segment[1:])
    return _same_path(segment[0], downloaded)


def _download_exec(pkg: dict) -> list[tuple[str, str]]:
    result = []
    for hook, script in _install_scripts(pkg).items():
        parts = _segments(script)
        for i, part in enumerate(parts):
            file = _download_output(part)
            if file and not file.startswith('-') and any(_executes(later, file) for later in parts[i + 1:]):
                result.append((hook, file))
        # Direct stdout-to-interpreter pipelines have no intermediate file path.
        pipe_parts = re.split(r'(?<!\|)\|(?!\|)', script)
        for left, right in zip(pipe_parts, pipe_parts[1:]):
            source = _segments(left)
            target = _segments(right)
            if not source or not target:
                continue
            command = source[-1]
            consumer = pathlib.PurePosixPath(target[0][0]).name if target[0] else ''
            if not command or consumer not in ('sh', 'bash', 'node'):
                continue
            producer = pathlib.PurePosixPath(command[0]).name
            if producer not in ('curl', 'wget') or not _url_in(' '.join(command)):
                continue
            output = _download_output(command)
            if producer == 'curl' and output not in (None, '-'):
                continue
            if producer == 'wget' and output != '-' and '-qO-' not in command:
                continue
            result.append((hook, f'stdout|{consumer}'))
    return result


CREDENTIAL_FILE = re.compile(
    r'(?:\.npmrc|(?:^|[/~])\.env(?:\b|[./])|\.aws/credentials|\.ssh/id_[\w-]+|'
    r'\.config/gh/hosts\.yml|\.docker/config\.json)', re.I,
)
SECRET_ENV = re.compile(
    r'\b(?:NPM|GH|GITHUB|GITLAB|AWS|AZURE|GOOGLE|GCP|CI|PYPI|TWINE)[\w]*'
    r'(?:TOKEN|SECRET|KEY|PASSWORD|CREDENTIAL|AUTH)[\w]*\b|'
    r'\b(?:TOKEN|SECRET|PASSWORD|API_KEY|AUTH_TOKEN)\b', re.I,
)
CURL_DATA = re.compile(r'(?:^|\s)(?P<option>-d|--data(?:-binary|-raw|-urlencode)?)\s+'
                       r'(?:(?P<q>[\'\"])(?P<quoted>.*?)(?P=q)|(?P<bare>[^\s;|&]+))', re.I | re.S)
JS_CALL = re.compile(r'\b(fetch|axios\.post|https?\.request)\s*\(')
VAR_ASSIGN = re.compile(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.{1,2000}?)(?:;|\n)', re.S)


def _mask_js(source: str, *, strings: bool = False) -> str:
    """Preserve offsets while ignoring comments and, optionally, string contents."""
    out = list(source); index = 0; quote = None; escaped = False
    while index < len(source):
        char = source[index]
        if quote:
            if strings and char != '\n': out[index] = ' '
            if escaped: escaped = False
            elif char == '\\': escaped = True
            elif char == quote: quote = None
            index += 1; continue
        if char in ('\'', '"', '`'):
            quote = char
            if strings: out[index] = ' '
            index += 1; continue
        if source.startswith('//', index):
            end = source.find('\n', index)
            end = len(source) if end < 0 else end
            out[index:end] = ' ' * (end - index)
            index = end; continue
        if source.startswith('/*', index):
            end = source.find('*/', index + 2)
            end = len(source) if end < 0 else end + 2
            for j in range(index, end):
                if source[j] != '\n': out[j] = ' '
            index = end; continue
        index += 1
    return ''.join(out)


def _assignments(source: str):
    code = _mask_js(source, strings=True)
    for match in VAR_ASSIGN.finditer(code):
        yield match.group(1), source[match.start(2):match.end(2)]


def _credential_source(fragment: str) -> bool:
    code = _mask_js(fragment, strings=True)
    for match in re.finditer(r'\bprocess\.env\b', code):
        suffix = fragment[match.end():]
        if suffix.startswith('.'):
            name = re.match(r'\.([A-Za-z_$][\w$]*)', suffix)
            if name and SECRET_ENV.search(name.group(1)):
                return True
        elif suffix.startswith('['):
            name = re.match(r'\[\s*[\'\"]([^\'\"]+)[\'\"]\s*\]', suffix)
            if name and SECRET_ENV.search(name.group(1)):
                return True
        else:
            return True  # the entire environment is sent
    for match in re.finditer(r'\b(?:fs\.)?(?:readFileSync|readFile|execSync)\s*\(', code, re.I):
        call = _js_call_body(fragment, match.end() - 1)
        if not call:
            continue
        argument = call[0][:300]
        if (match.group().lower().startswith('execsync') and
            re.search(r'\bgh\s+auth\s+token\b', argument, re.I)):
            return True
        if CREDENTIAL_FILE.search(argument):
            return True
    return False


def _shell_credential_source(fragment: str) -> bool:
    # A shell command name inside ordinary data does not read a credential. Only
    # an actual command substitution can feed its output into curl's request body.
    for match in re.finditer(r'(?<!\\)\$\(([^()]{1,300})\)|(?<!\\)`([^`]{1,300})`', fragment):
        command = match.group(1) or match.group(2)
        if re.search(r'\bgh\s+auth\s+token\b', command, re.I):
            return True
        if re.search(r'\bcat\s+', command, re.I) and CREDENTIAL_FILE.search(command):
            return True
    return False


def _curl_uses_post(tokens: list[str]) -> bool:
    """curl -d defaults to POST unless an explicit method overrides it."""
    for index, token in enumerate(tokens):
        if token in ('-X', '--request') and index + 1 < len(tokens):
            return tokens[index + 1].upper() == 'POST'
        if token.startswith('--request='):
            return token.split('=', 1)[1].upper() == 'POST'
        if token.startswith('-X') and len(token) > 2:
            return token[2:].upper() == 'POST'
    return True


def _url_in(fragment: str) -> bool:
    return any(_external_url(match.group().rstrip('.,);]}')) for match in REMOTE_URL.finditer(fragment))


def _direct_secret_post(pkg: dict) -> bool:
    for script in _install_scripts(pkg).values():
        for command in re.split(r'&&|\|\||[;\n]', script):
            tokens = _tokens(command)
            if (not tokens or pathlib.PurePosixPath(tokens[0]).name != 'curl'
                or not _url_in(command) or not _curl_uses_post(tokens)):
                continue
            for data in CURL_DATA.finditer(command):
                argument = data.group('quoted') or data.group('bare') or ''
                # Single quotes and an escaped dollar sign transmit literal text.
                # --data-raw also sends a literal @path rather than reading a file.
                expands = data.group('q') != "'" and '\\$' not in argument
                if ((expands and _shell_credential_source(argument)) or
                    (data.group('option').lower() != '--data-raw' and
                     argument.startswith('@') and CREDENTIAL_FILE.search(argument[1:])) or
                    (expands and re.search(r'\$\{?([A-Za-z_][\w]*)\}?', argument) and
                     any(SECRET_ENV.search(name) for name in
                         re.findall(r'\$\{?([A-Za-z_][\w]*)\}?', argument)))):
                    return True
    return False


def _js_call_body(source: str, open_paren: int) -> tuple[str, int] | None:
    """Bounded lexical parentheses reader, not a JavaScript interpreter."""
    depth = 1; quote = None; escaped = False
    for index in range(open_paren + 1, min(len(source), open_paren + 5000)):
        char = source[index]
        if quote:
            if escaped: escaped = False
            elif char == '\\': escaped = True
            elif char == quote: quote = None
        elif char in ('\'', '"', '`'):
            quote = char
        elif char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            if depth == 0:
                return source[open_paren + 1:index], index + 1
    return None


def _top_args(body: str) -> list[str]:
    parts = []; start = 0; depth = 0; quote = None; escaped = False
    for index, char in enumerate(body):
        if quote:
            if escaped: escaped = False
            elif char == '\\': escaped = True
            elif char == quote: quote = None
        elif char in ('\'', '"', '`'):
            quote = char
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
        elif char == ',' and depth == 0:
            parts.append(body[start:index].strip()); start = index + 1
    parts.append(body[start:].strip())
    return parts


def _secret_vars(source: str) -> set[str]:
    assignments = list(_assignments(source))
    # A name declared more than once may refer to a different lexical binding at
    # the send site. Without a JS scope analysis, do not infer that it is secret.
    counts: dict[str, int] = {}
    for name, _ in assignments:
        counts[name] = counts.get(name, 0) + 1
    return {name for name, expression in assignments
            if counts[name] == 1 and _credential_source(expression)}


def _contains_secret(value: str, source: str, secret_vars: set[str]) -> bool:
    if _credential_source(value):
        return True
    code = _mask_js(value, strings=True)
    return any(re.search(rf'(?<![\w$.]){re.escape(name)}\b(?!\s*:)', code)
               for name in secret_vars)


def _external_argument(arg: str, source: str) -> bool:
    if _url_in(arg):
        return True
    name = arg.strip()
    if not re.fullmatch(r'[A-Za-z_$][\w$]*', name):
        return False
    return any(var == name and _url_in(_mask_js(expression))
               for var, expression in _assignments(source))


def _object_property(options: str, name: str) -> str | None:
    text = _mask_js(options).strip()
    if not text.startswith('{') or not text.endswith('}'):
        return None
    for entry in _top_args(text[1:-1]):
        match = re.match(rf'\s*[\'\"]?{re.escape(name)}[\'\"]?\s*:\s*(.+)\s*$', entry, re.S)
        if match:
            return match.group(1).strip()
    return None


def _external_request_options(options: str, kind: str) -> bool:
    host = (_object_property(options, 'hostname') or _object_property(options, 'host') or '')
    if not host:
        return False
    host = host.strip().strip('\'\"')
    protocol = 'https' if kind == 'https.request' else 'http'
    return bool(_external_url(f'{protocol}://{host}'))


def _js_external_post(source: str) -> bool:
    secret_vars = _secret_vars(source)
    code = _mask_js(source)
    callable_code = _mask_js(source, strings=True)
    for match in JS_CALL.finditer(callable_code):
        call = _js_call_body(code, match.end() - 1)
        if not call:
            continue
        body, end = call; args = _top_args(body)
        kind = match.group(1)
        if kind == 'axios.post':
            if len(args) < 2 or not _external_argument(args[0], source):
                continue
            if _contains_secret(args[1], source, secret_vars):
                return True
        elif kind == 'fetch':
            if len(args) < 2 or not _external_argument(args[0], source):
                continue
            options = args[1]
            if (_object_property(options, 'method') or '').strip('\'\"').upper() != 'POST':
                continue
            payload = _object_property(options, 'body')
            if payload and _contains_secret(payload, source, secret_vars):
                return True
        else:
            if not args:
                continue
            options = args[0] if args[0].lstrip().startswith('{') else args[1] if len(args) > 1 else ''
            destination = (_external_request_options(options, kind) if options == args[0]
                           else _external_argument(args[0], source))
            if not destination or (_object_property(options, 'method') or '').strip('\'\"').upper() != 'POST':
                continue
            declaration = re.search(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*$',
                                    source[max(0, match.start() - 80):match.start()])
            if not declaration:
                continue
            request = re.escape(declaration.group(1))
            for send in re.finditer(rf'\b{request}\.(?:write|end)\s*\(', callable_code[end:end + 4000]):
                start = end + send.end() - 1
                sent = _js_call_body(source, start)
                if sent and _contains_secret(sent[0], source, secret_vars):
                    return True
    return False


def _secret_send(files: Mapping[str, bytes], pkg: dict) -> tuple[str, ...]:
    paths = ['package.json'] if _direct_secret_post(pkg) else []
    for script in _install_scripts(pkg).values():
        for ref in re.findall(r'\bnode\s+(?:\./)?([\w./-]+\.(?:js|cjs|mjs))\b', script, re.I):
            if ref in files and _js_external_post(_text(files[ref])):
                paths.extend(('package.json', ref))
    return tuple(sorted(set(paths)))


def _linked_exec(text: str) -> dict[str, int]:
    """New *expressions*, not independent tokens on a changed minified line."""
    if not LINKED_EXEC.search(text):
        return {}
    clean = _mask_js(text)
    code = _mask_js(text, strings=True)
    return {re.sub(r'\s+', '', match.group()): text.count('\n', 0, match.start()) + 1
            for match in LINKED_EXEC.finditer(clean) if code[match.start():match.start() + 4].strip()}


def _external_url(value: str) -> str | None:
    if not 8 <= len(value) <= 2048 or any(ord(c) < 32 for c in value):
        return None
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
    except ValueError:
        return None
    if parsed.scheme not in ('http', 'https') or not host:
        return None
    host = host.lower()
    if host == 'localhost' or host.endswith(('.localhost', '.local')):
        return None
    try:
        if not ipaddress.ip_address(host).is_global:
            return None
    except ValueError:
        if '.' not in host:
            return None
    return value


def _decoded_urls(text: str):
    """Only literal decoders; package JavaScript is never evaluated."""
    for match in CHAR_CODE.finditer(text):
        try:
            chars = [int(part.strip(), 16 if part.strip().lower().startswith('0x') else 10)
                     for part in match.group(1).split(',')]
            value = ''.join(chr(code) for code in chars)
        except (ValueError, OverflowError):
            continue
        if url := _external_url(value):
            yield match, url
    for pattern in (ATOB_LITERAL, BUFFER_BASE64):
        for match in pattern.finditer(text):
            try:
                value = base64.b64decode(match.group(2), validate=True).decode('utf-8')
            except (ValueError, UnicodeError):
                continue
            if url := _external_url(value):
                yield match, url


def _decoded_use(text: str, start: int, end: int) -> str | None:
    prefix = text[max(0, start - 96):start]
    if SOURCE_URL.search(prefix):
        return 'sourceUrl'
    if NETWORK_CALL.search(prefix):
        return 'network_call'
    declaration = re.search(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*$', prefix)
    if declaration:
        var = re.escape(declaration.group(1))
        tail = text[end:end + 4000]
        if re.search(rf'\bsourceUrl\s*[:=]\s*{var}\b', tail, re.I):
            return 'sourceUrl'
        if re.search(rf'(?:\bfetch|\baxios\.(?:get|post|request)|\bhttps?\.request|'
                     rf'\bhttps?\.get|\bnew\s+WebSocket)\s*\(\s*{var}\b', tail, re.I):
            return 'network_call'
    return None


def _concealed_destinations(files: Mapping[str, bytes]) -> dict[str, list[tuple[str, str, int]]]:
    found = {}
    for path, data in files.items():
        if pathlib.PurePosixPath(path).suffix.lower() not in CODE_EXT:
            continue
        raw = _text(data)
        if not (CHAR_CODE.search(raw) or ATOB_LITERAL.search(raw) or BUFFER_BASE64.search(raw)):
            continue
        text = _mask_js(raw)
        code = _mask_js(text, strings=True)
        uses = []
        for match, url in _decoded_urls(text):
            if not code[match.start():match.start() + 6].strip():
                continue
            if use := _decoded_use(text, match.start(), match.end()):
                uses.append((url, use, text.count('\n', 0, match.start()) + 1))
        if uses:
            found[path] = uses
    return found


def scan_pair(old_files: Mapping[str, bytes], new_files: Mapping[str, bytes],
              *, incomplete: bool = False) -> list[Finding]:
    """Evaluate one pair; package roots are relative-path→bytes maps.

    `unknown` is returned when required input is missing or was size-limited.
    Do not turn an unknown result into a negative label.
    """
    definitions = {name: (disposition, description) for name, disposition, description in RULES}
    old_pkg = _package(old_files); new_pkg = _package(new_files)
    if old_pkg is None or new_pkg is None or not old_pkg.get('name') or old_pkg.get('name') != new_pkg.get('name'):
        return [Finding(name, 'unknown', disposition, 'package.json 누락·파싱 실패 또는 서로 다른 패키지')
                for name, disposition, _ in RULES]
    results: dict[str, Finding] = {}
    def put(name: str, hit: bool, reason: str, paths: tuple[str, ...] = (), lines: tuple[int, ...] = ()):
        disposition, _ = definitions[name]
        results[name] = Finding(name, 'hit' if hit else 'no_hit', disposition, reason, paths if hit else (), lines if hit else ())
    package_changed = old_files.get('package.json') != new_files.get('package.json')
    target = _download_exec(new_pkg); prior = _download_exec(old_pkg)
    download_hit = package_changed and bool(set(target) - set(prior))
    put('R_download_exec', download_hit,
        '새 설치 명령에서 다운로드 출력 경로와 뒤의 실행 경로가 일치' if download_hit else '신규 동일 파일 다운로드·실행 경로 미확인',
        ('package.json',), (_line(_text(new_files['package.json']), r'"(?:preinstall|install|postinstall)"'),))

    target_paths = _secret_send(new_files, new_pkg)
    prior_paths = _secret_send(old_files, old_pkg)
    secret_changed = package_changed or any(old_files.get(path) != new_files.get(path) for path in target_paths)
    secret_hit = bool(target_paths) and not prior_paths and secret_changed
    put('R_secret_send', secret_hit,
        '변경된 설치 경로가 자격정보 읽기와 외부 전송을 연결' if secret_hit else '신규 설치 경로의 자격정보 전송 미확인',
        target_paths, tuple(_line(_text(new_files.get(path)), r'\.npmrc|gh\s+auth\s+token') for path in target_paths))

    old_install = '\n'.join(_install_scripts(old_pkg).values())
    new_install = '\n'.join(_install_scripts(new_pkg).values())
    wipe_hit = package_changed and bool(ROOT_WIPE.search(new_install)) and not ROOT_WIPE.search(old_install)
    put('R_install_root_wipe', wipe_hit,
        '설치 훅에 루트 디렉터리 재귀·강제 삭제 명령 추가' if wipe_hit else '신규 루트 삭제 명령 미확인',
        ('package.json',), (_line(_text(new_files['package.json']), r'--no-preserve-root'),))

    gyp_paths = _new_gyp_command_exec(old_files, new_files, old_pkg, new_pkg)
    if gyp_paths is None:
        results['R_new_gyp_command_exec'] = Finding(
            'R_new_gyp_command_exec', 'unknown', 'review',
            'binding.gyp가 호출하는 JS 파일을 읽지 못해 판정 불가')
    else:
        put('R_new_gyp_command_exec', bool(gyp_paths),
            '새로 도달 가능한 node-gyp 명령 치환이 JS 파일을 설치 시 호출; JS의 악성 행위는 별도 확인 필요'
            if gyp_paths else '새로 실행되는 node-gyp JS 명령 치환 미확인',
            ('binding.gyp', *gyp_paths),
            tuple(_line(_text(new_files.get(path)), r'<!(?:@)?\s*\(?\s*(?:node|nodejs)')
                  if path == 'binding.gyp' else 1 for path in ('binding.gyp', *gyp_paths)))

    process_paths = _install_payload_process(old_files, new_files, old_pkg, new_pkg)
    if process_paths is None:
        results['R_install_payload_process'] = Finding(
            'R_install_payload_process', 'unknown', 'review',
            '설치 진입 파일이 없어 부속 파일 실행 여부 판정 불가')
    else:
        put('R_install_payload_process', bool(process_paths),
            '새 설치 경로의 JS에 child_process 호출과 부속 파일 참조가 함께 있음; 실제 인자 흐름 확인 필요'
            if process_paths else '새 설치 경로의 부속 파일 실행 연결 미확인',
            process_paths, tuple(1 for _ in process_paths))

    # Only changed code can introduce a behavior. Keep this selection shared by
    # the source-based rules so unchanged bundles are not parsed repeatedly.
    changed_code = {path: data for path, data in new_files.items()
                    if pathlib.PurePosixPath(path).suffix.lower() in CODE_EXT
                    and old_files.get(path) != data}
    obf_paths = []; obf_lines = []
    for path, data in changed_code.items():
        current_expressions = _linked_exec(_text(data))
        prior_expressions = _linked_exec(_text(old_files.get(path)))
        added = current_expressions.keys() - prior_expressions.keys()
        if added:
            obf_paths.append(path)
            obf_lines.append(min(current_expressions[item] for item in added))
    put('R_diff_obfuscation', bool(obf_paths),
        '새 디코딩 결과를 eval/Function이 직접 실행; 악성 행위는 미확인' if obf_paths else '새 디코딩→동적 실행 표현식 미확인',
        tuple(obf_paths), tuple(obf_lines))

    dest_paths = []; dest_lines = []
    for path, uses in _concealed_destinations(changed_code).items():
        # Compare the same path only. A URL elsewhere in the old package does
        # not make a newly reachable decoded destination old behavior.
        prior_uses = _concealed_destinations({path: old_files[path]}).get(path, []) if path in old_files else []
        old_pairs = {(url, use) for url, use, _ in prior_uses}
        introduced = [(url, use, line) for url, use, line in uses
                      if (url, use) not in old_pairs]
        if introduced:
            dest_paths.append(path); dest_lines.append(introduced[0][2])
    put('R_concealed_destination', bool(dest_paths),
        '새 literal 디코더의 외부 URL이 sourceUrl 또는 네트워크 호출 인자로 연결; 목적은 검토 필요'
        if dest_paths else '새로 숨긴 외부 URL의 네트워크 사용 미확인',
        tuple(dest_paths), tuple(dest_lines))
    opaque = install_opaque_child.scan_pair(old_files, new_files)
    if opaque.status == 'unknown':
        results['R_install_opaque_child'] = Finding(
            'R_install_opaque_child', 'unknown', 'review', opaque.reason)
    else:
        put('R_install_opaque_child', opaque.status == 'hit', opaque.reason,
            opaque.paths, tuple(_line(_text(new_files.get(path)), r'\b(?:spawn|exec)\s*\(')
                                for path in opaque.paths))
    if incomplete:
        for name in ('R_secret_send', 'R_new_gyp_command_exec', 'R_install_payload_process',
                     'R_diff_obfuscation', 'R_concealed_destination',
                     'R_install_opaque_child'):
            finding = results[name]
            if finding.status == 'no_hit':
                results[name] = Finding(name, 'unknown', finding.disposition, '일부 파일이 크기 제한·링크·읽기 오류로 누락되어 미적중 확정 불가')
    return [results[name] for name, _, _ in RULES]


def read_root(root: pathlib.Path) -> tuple[dict[str, bytes], list[str]]:
    root = root.resolve(strict=True)
    files: dict[str, bytes] = {}; skipped: list[str] = []; total = 0
    for path in sorted(root.rglob('*')):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            skipped.append(rel + ':symlink'); continue
        if not path.is_file(): continue
        try:
            size = path.stat().st_size
            if size > MAX_FILE or total + size > MAX_TOTAL:
                skipped.append(rel + ':size_limit'); continue
            data = path.read_bytes()
        except OSError:
            skipped.append(rel + ':read_error'); continue
        files[rel] = data; total += len(data)
    return files, skipped


def scan_pair_dirs(normal_root: pathlib.Path, target_root: pathlib.Path) -> dict:
    old, old_skipped = read_root(normal_root)
    new, new_skipped = read_root(target_root)
    findings = scan_pair(old, new, incomplete=bool(old_skipped or new_skipped))
    old_pkg, new_pkg = _package(old), _package(new)
    return {'ruleset_version': RULESET_VERSION,
            'package': (new_pkg or {}).get('name'),
            'normal_version': (old_pkg or {}).get('version'),
            'target_version': (new_pkg or {}).get('version'),
            'identity_match': bool(old_pkg and new_pkg and old_pkg.get('name') == new_pkg.get('name')),
            'findings': [asdict(finding) for finding in findings],
            'skipped': {'normal': old_skipped, 'target': new_skipped}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--normal-dir', type=pathlib.Path, required=True)
    parser.add_argument('--target-dir', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path)
    args = parser.parse_args()
    result = scan_pair_dirs(args.normal_dir, args.target_dir)
    payload = json.dumps(result, ensure_ascii=False, indent=2) + '\n'
    if args.output: args.output.write_text(payload)
    else: print(payload, end='')


if __name__ == '__main__': main()

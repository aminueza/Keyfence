from __future__ import annotations

import bisect
import fnmatch
import itertools
import json
import os
import re
import shutil
import sys
import sysconfig
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import NamedTuple

SENSITIVE_NAMES = (
    ".env", ".env.*", "*.env", ".envrc", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks",
    "*.keystore", "*.ppk", "*.kdbx", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    ".netrc", "_netrc", ".npmrc", ".pypirc", ".git-credentials", "credentials",
    "credentials.*", "*credentials.json", "*-credentials.*", "secrets.*", "*.secret",
    "*.secrets", "*.tfvars", "service-account*.json", "kubeconfig", "*.kubeconfig",
)
SENSITIVE_PATHS = (
    "*/.aws/credentials", "*/.docker/config.json", "*/.ssh/*", "*/.kube/config",
    "*/.config/gcloud/*credentials*", "*/.gnupg/*",
)
SENSITIVE_DIRS = tuple(pattern[:-2] for pattern in SENSITIVE_PATHS if pattern.endswith("/*"))
SAFE_NAMES = (".env.example", ".env.sample", ".env.template", ".env.dist", "*.pub", "mitmproxy-ca-cert.pem")
SAFE_ENV_NAMES = tuple(name for name in SAFE_NAMES if name.startswith(".env"))
FILE_TOOLS = {"read", "edit", "write", "multiedit", "notebookedit"}
GREP_TOOLS = {"grep"}
SHELL_TOOLS = {"bash", "powershell"}
PATH_KEYS = ("file_path", "notebook_path", "path")
_WORD_SEPARATORS = re.compile(r"""[\s;&|()`<>"'=,:]+""")
_URL_WITH_SCHEME = re.compile(r"""(?<![A-Za-z0-9+.-])(?:https?|ftps?|wss?)://[^\s;&|()<>"']*""", re.IGNORECASE)
_GLOB = re.compile(r"[*?]+")
_BRACKET_EXPANSION_LIMIT = 10000
_BRACKET_EXPANSION_CHAR_BUDGET = 1_000_000
_BRACKET_TOTAL_LIMIT = 50000
_LONG_OPTION = r"--[\w-]+(?:=\S*)?"
_AWS_VAULT_WORDS = 16
_PREFIX_WORD = (r"(?:sudo|xargs|nohup|time|nice|exec|env|timeout|doas|stdbuf|command|builtin|eval"
                r"|(?:ba|da|k|z)?sh|aws-vault|[A-Za-z_]\w*=\S*)")
_WRAPPER_PATH = r"(?:(?:/[\w.-]+)*/)?"
_PREFIXES = (
    rf"(?:(?:sudo|xargs|nohup|time|nice|exec)(?:\s+-\S+(?:\s+[^-\s]\S*)?)*\s+|(?:command(?:\s+-p)?|builtin|eval)\s+|"
    rf"(?:ba|da|k|z)?sh\s+(?:-\S+\s+)*-\w*c\s+[\"']?|[A-Za-z_]\w*=\S*\s+"
    rf"|env(?=(?P<kf_env>(?:\s+-[uC]\s+\S+|\s+--(?:unset|chdir)(?:[=\s]\S+)?|\s+--(?!split-string\b)[\w-]+(?:=\S*)?"
    rf"|\s+-(?!S\b)\w+)*))(?P=kf_env)(?:\s+--)?(?:\s+|\s+(?:-S\s*|--split-string[=\s])[\"'])"
    rf"|timeout(?=(?P<kf_timeout>(?:\s+\d+(?:\.\d+)?[smhd]?|\s+-s\s+\S+|\s+--(?:signal|kill-after)(?:[=\s]\S+)?"
    rf"|\s+{_LONG_OPTION}|\s+-\w+|\s+--(?=\s))*))(?P=kf_timeout)(?:\s+--)?\s+"
    rf"|doas(?=(?P<kf_doas>(?:\s+-[aCu]\s+\S+|\s+{_LONG_OPTION}|\s+-\w+)*))(?P=kf_doas)(?:\s+--)?\s+"
    rf"|stdbuf(?=(?P<kf_stdbuf>(?:\s+-[oie]\s+\S+|\s+--(?:input|output|error)(?:[=\s]\S+)?"
    rf"|\s+{_LONG_OPTION}|\s+-\w+)*))(?P=kf_stdbuf)(?:\s+--)?\s+"
    rf"|aws-vault\s+exec\s+(?:(?!--[^\S\n])(?!{_PREFIX_WORD}(?![\w-]))\S+[^\S\n]+){{0,{_AWS_VAULT_WORDS}}}"
    rf"(?:--[^\S\n]+)?)*")
_START = r"(?:^|[;&|(`{]|\b(?:then|do|else)\b)\s*" + _WRAPPER_PATH + _PREFIXES + r"(?:(?:/[\w.-]+)+/)?"
_DECLARE = r"(?:declare|typeset)(?P<opts>(?:\s+-[A-Za-z]+)*)"
_FUNCTION_OPTION = re.compile(r"[fF]")
_DUMP_END = r"\s*(?:[\"']\s*)?(?:$|[;&|)>`])"
_DUMP_COMMANDS = re.compile(
    _START + r"(?:env|printenv|export(?:\s+-p)?|set|\"(?:env|printenv|set)\"|'(?:env|printenv|set)'|" + _DECLARE + r")" + _DUMP_END,
    re.MULTILINE)
_SECRET_VAR = r"[A-Za-z_]*(?:SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z_]*"
_SECRET_VAR_REF = re.compile(r"\$\{?" + _SECRET_VAR + r"\b", re.IGNORECASE)
_NAMED_DUMP = re.compile(
    _START + r"(?:printenv\s+" + _SECRET_VAR + r"\b|(?P<echo>(?:echo|printf)\b))",
    re.IGNORECASE | re.MULTILINE)
_PROC_ENVIRON = re.compile(r"/proc/[^/\s]+/environ", re.IGNORECASE)
_NEWLINE = re.compile(r"\n")
_HERESTRING = re.compile(r"<<<(?!<)")
_ECHO_WORD = re.compile(r"(?:echo|printf)\b", re.IGNORECASE)
_PRINTENV_NAME = re.compile(r"printenv\s+" + _SECRET_VAR + r"\b", re.IGNORECASE)
_OPTION_LIMIT = 32
_SEGMENT_SCAN_LIMIT = 500
_OPTION = r"\s+-[^\s=;&|]+(?:=[^\s;&|]*|\s+[^-\s;&|][^\s;&|]*)?"
_O = r"(?:%s){0,%d}" % (_OPTION, _OPTION_LIMIT)
_KUBECTL_SECRET = r"(?<!\S)(?:[\w.-]+,)*secrets?(?:/\S*)?(?:,[\w.-]+)*(?!\S)"
_KUBECTL_SECRET_TYPE = r"(?<!\S)(?:[\w.-]+,)*secrets?/\S*(?!\S)"
_KUBECTL_DATA_FORMAT = (r"(?:(?:-o|--output)[\s=]*[\"']?"
                        r"(?:yaml|kyaml|json|jsonpath|go-template|custom-columns|template)|--template\b)")
_GCLOUD_TRACK = rf"(?:\s+(?:alpha|beta)\b{_O})?"
_KUBECTL_GET_SECRET = (rf"(?:{_O}\s+get\b{_O}\s+{_KUBECTL_SECRET}"
                       rf"|(?=[^;&|\n]{{0,{_SEGMENT_SCAN_LIMIT}}}\sget\b)(?=[^;&|\n<>]{{0,{_SEGMENT_SCAN_LIMIT}}}{_KUBECTL_SECRET_TYPE}))")
_SECRET_BODY = (
    rf"aws{_O}\s+secretsmanager\s+get-secret-value|(?P<ssm>aws{_O}\s+ssm\s+get-parameters?)\b|"
    rf"aws{_O}\s+configure\s+(?:get\s+\S*(?:secret|token|key)|export-credentials)|"
    rf"aws{_O}\s+sts\s+(?:get-session-token|get-federation-token|assume-role\S*)|aws{_O}\s+ecr\s+get-login-password|"
    rf"op{_O}\s+read|op(?=[^\n]{{0,{_SEGMENT_SCAN_LIMIT}}}(?:--reveal|--format[= ]json|--fields)){_O}\s+item\s+get\b|"
    rf"vault{_O}\s+(?:kv\s+get|read)|(?P<doppler>doppler{_O}\s+secrets)\b|"
    rf"kubectl(?=[^\n]{{0,{_SEGMENT_SCAN_LIMIT}}}{_KUBECTL_DATA_FORMAT}){_KUBECTL_GET_SECRET}|"
    rf"(?P<configview>kubectl{_O}\s+config\s+view)\b|"
    rf"gcloud{_O}{_GCLOUD_TRACK}\s+secrets\s+versions\s+access|"
    rf"gcloud{_O}{_GCLOUD_TRACK}\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token|"
    rf"az{_O}\s+keyvault\s+secret\s+show|az{_O}\s+account\s+get-access-token|"
    rf"(?P<ghstatus>gh{_O}\s+auth\s+status)\b|gh{_O}\s+auth\s+token|heroku{_O}\s+config(?::get)?|"
    rf"infisical{_O}\s+(?:secrets|export)|bw{_O}\s+(?:get|list\s+items)"
)
_SECRET_COMMANDS = re.compile(_START + r"(?P<cmd>" + _SECRET_BODY + r")\b", re.IGNORECASE | re.MULTILINE)
_SECRET_IN_PREFIX = re.compile(r"(?P<cmd>(?<![\w-])(?:" + _SECRET_BODY + r"))\b", re.IGNORECASE)
_READING = re.compile(_START + r"\Z", re.IGNORECASE | re.MULTILINE)
_AWS_VAULT = re.compile(r"aws-vault", re.IGNORECASE)
_WITH_DECRYPTION = re.compile(r"--with-decryption", re.IGNORECASE)
_DOPPLER_DUMP = re.compile(r"\s+(?:download|get)\b", re.IGNORECASE)
_ONLY_NAMES = re.compile(r"--only-names", re.IGNORECASE)
_RAW = re.compile(r"--raw", re.IGNORECASE)
_SHOW_TOKEN = re.compile(r"--show-token", re.IGNORECASE)
_TAIL_OF_HEAD = {"ssm": _WITH_DECRYPTION, "configview": _RAW, "ghstatus": _SHOW_TOKEN}
_LONG_LINE = rf"(?=[^\n]{{{_SEGMENT_SCAN_LIMIT + 1}}})"
_UNCHECKED_COMMANDS = re.compile(
    _START + r"(?P<cmd>"
    rf"(?:aws|op|vault|doppler|kubectl|gcloud|az|gh|heroku|infisical|bw|kubectl{_O}\s+get"
    rf"|gcloud{_O}\s+(?:alpha|beta))(?=(?:{_OPTION}){{{_OPTION_LIMIT + 1}}})|"
    rf"op{_LONG_LINE}(?={_O}\s+item\s+get\b)|kubectl{_LONG_LINE}(?={_KUBECTL_GET_SECRET})"
    r")", re.IGNORECASE | re.MULTILINE)
HOOK_COMMAND = "keyfence hook claude-code"
HOOK_ARGS = ["hook", "claude-code"]
HOOK_MATCHER = "Read|Edit|Write|MultiEdit|NotebookEdit|Grep|Bash|PowerShell"
PROMPT_HOOK_MIN_CLAUDE_CODE = "2.1.295"
_DENY_BASE = (
    "./.env", "./.env.*", "./**/.env", "./**/.env.*", "./**/*.pem",
    "./**/*.key", "./**/credentials*", "./**/secrets.*", "./**/*.tfvars",
    "~/.aws/credentials", "~/.ssh/**", "~/.netrc", "~/.npmrc",
    "~/.pypirc", "~/.git-credentials", "~/.docker/config.json", "~/.kube/config",
)
DENY_RULES = tuple(f"Read({p})" for p in _DENY_BASE) + tuple(f"Edit({p})" for p in _DENY_BASE) + tuple(
    f"Read(!{name})" for name in SAFE_ENV_NAMES
) + tuple(f"Edit(!{name})" for name in SAFE_ENV_NAMES)
STALE_DENY_RULES = tuple(f"NotebookEdit({p})" for p in _DENY_BASE) + tuple(
    f"NotebookEdit(!{name})" for name in SAFE_ENV_NAMES
)


def find_executable(name: str) -> str | None:
    for entry in os.environ.get("PATH", os.defpath).split(os.pathsep):
        if os.path.isabs(entry):
            found = shutil.which(os.path.join(entry, name))
            if found:
                return found
    return None


def resolve_command(command: Sequence[str]) -> list[str]:
    if os.path.dirname(command[0]):
        return list(command)
    found = find_executable(command[0])
    if found is None:
        raise FileNotFoundError(f"{command[0]} not found on PATH")
    return [found, *command[1:]]


def script_dirs() -> list[Path]:
    dirs = [Path(sys.executable).parent]
    schemes = (None, "nt_user", "posix_user")
    for scheme in schemes:
        try:
            paths = sysconfig.get_paths() if scheme is None else sysconfig.get_paths(scheme=scheme)
        except (KeyError, ValueError):
            continue
        scripts = paths.get("scripts")
        if scripts and Path(scripts) not in dirs:
            dirs.append(Path(scripts))
    return dirs


def find_script(name: str, finder=None) -> str | None:
    for folder in script_dirs():
        for candidate_name in (name, f"{name}.exe"):
            candidate = folder / candidate_name
            if candidate.is_file():
                return str(candidate)
    if finder is None:
        finder = find_executable
    return finder(name)


def missing_script(name: str) -> str:
    folders = ", ".join(str(folder) for folder in script_dirs())
    return (f"{name} not found. Searched {folders}, then absolute PATH entries. "
            f"Install keyfence in the Python environment at {sys.executable}.")


def keyfence_path() -> str:
    path = find_script("keyfence", find_executable)
    if path is None or not Path(path).is_absolute():
        raise ValueError(missing_script("keyfence") + " For pi, you can also use install-hooks pi --command PATH.")
    return path


def _hook_fields(command: str | None) -> dict:
    if not command or command == HOOK_COMMAND:
        return {"command": HOOK_COMMAND}
    if "hook claude-code" in command:
        return {"command": command}
    return {"command": command, "args": list(HOOK_ARGS)}


def _is_keyfence_executable(path: str) -> bool:
    path = path.strip()
    if len(path) >= 2 and path[0] == path[-1] and path[0] in "\"'":
        path = path[1:-1]
    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    return name in ("keyfence", "keyfence.exe", "keyfence.bat", "keyfence.cmd", "keyfence.com")


def _is_our_hook(hook: dict, fields: dict | None = None) -> bool:
    command = str(hook.get("command", ""))
    if command == HOOK_COMMAND:
        return True
    args = hook.get("args")
    if fields and command == fields["command"] and args == fields.get("args"):
        return True
    if isinstance(args, list) and [str(a) for a in args] == HOOK_ARGS:
        if not command or _is_keyfence_executable(command):
            return True
    head, _, tail = command.rpartition(" hook claude-code")
    return bool(head) and not tail.strip() and _is_keyfence_executable(head)


def _names_our_hook(hook: dict) -> bool:
    command = str(hook.get("command", ""))
    args = hook.get("args")
    if isinstance(args, list) and [str(a) for a in args] == HOOK_ARGS:
        if not command or "keyfence" in PurePosixPath(command.replace("\\", "/")).name.lower():
            return True
    if command == HOOK_COMMAND:
        return True
    head, _, tail = command.rpartition(" hook claude-code")
    return bool(head) and not tail.strip() and "keyfence" in PurePosixPath(head.replace("\\", "/")).name.lower()


def _sync_command(entries: list, fields: dict) -> bool:
    fixed = False
    for entry in entries:
        for hook in _entry_hooks(entry):
            if not _is_our_hook(hook, fields):
                continue
            if hook.get("command") != fields["command"]:
                hook["command"] = fields["command"]
                fixed = True
            if hook.get("args") != fields.get("args"):
                if "args" in fields:
                    hook["args"] = list(fields["args"])
                else:
                    hook.pop("args", None)
                fixed = True
            if hook.get("onFailure") != "block":
                hook["onFailure"] = "block"
                fixed = True
    return fixed


def _only_ours(entry, fields: dict | None = None) -> bool:
    nested = _entry_hooks(entry)
    return bool(nested) and all(_is_our_hook(hook, fields) for hook in nested)


def _sync_matcher(entries: list, fields: dict | None = None) -> bool:
    fixed = False
    for entry in entries:
        if _only_ours(entry, fields) and entry.get("matcher") != HOOK_MATCHER:
            entry["matcher"] = HOOK_MATCHER
            fixed = True
    return fixed


def is_sensitive(path: str) -> bool:
    posix = PurePosixPath(path.replace("\\", "/").casefold())
    name = posix.name
    if any(fnmatch.fnmatch(name, pattern) for pattern in SAFE_NAMES):
        return False
    if any(fnmatch.fnmatch(name, pattern) for pattern in SENSITIVE_NAMES):
        return True
    full = str(posix) if posix.is_absolute() else "/" + str(posix)
    return any(fnmatch.fnmatch(full, pattern) for pattern in SENSITIVE_PATHS + SENSITIVE_DIRS)


def _is_url_remainder(word: str) -> bool:
    if not word.startswith("//"):
        return False
    rest = word[2:]
    host_end = len(rest)
    for sep in ("/", "?", ":"):
        idx = rest.find(sep)
        if idx != -1 and idx < host_end:
            host_end = idx
    host = rest[:host_end]
    if "." not in host or host.startswith("."):
        return False
    after_host = rest[host_end:]
    if "?" in after_host:
        q_idx = after_host.find("?")
        query_part = after_host[q_idx + 1:]
        if "=" in query_part or "&" in query_part or query_part.isalnum():
            return True
        return False
    if any(c in after_host for c in "*?["):
        return False
    return True


def _mask_url_spans(command: str) -> str:
    return _URL_WITH_SCHEME.sub(lambda match: "\0" * len(match.group(0)), command)


class _ExpansionTooLarge(Exception):
    pass


class _ExpansionTooWide(_ExpansionTooLarge):
    pass


def _bracket_class_spans(word: str) -> list[tuple[int, int, str]]:
    spans = []
    index = 0
    length = len(word)
    while index < length:
        if word[index] != "[":
            index += 1
            continue
        start = index
        index += 1
        body = index
        while index < length and word[index] not in "]/":
            index += 1
        if index < length and word[index] == "]" and index > body:
            spans.append((start, index + 1, word[body:index]))
            index += 1
            continue
        if index >= length:
            break
        index = start + 1 if word[index] == "]" else index
    return spans


def _expanded_bracket_length(word: str) -> int:
    return len(word) - sum(end - start - 1 for start, end, _body in _bracket_class_spans(word))


def _bracket_expansion_size(word: str) -> int:
    spans = _bracket_class_spans(word)
    length = len(word) - sum(end - start - 1 for start, end, _body in spans)
    size = 1
    for _start, _end, body in spans:
        size *= len(_bracket_class_chars(body))
        if size > _BRACKET_EXPANSION_LIMIT:
            raise _ExpansionTooLarge(word)
        if size * length > _BRACKET_EXPANSION_CHAR_BUDGET:
            raise _ExpansionTooWide(word)
    return size


def _bracket_class_chars(body: str) -> list[str]:
    chars: list[str] = []
    index = 0
    while index < len(body):
        low = body[index]
        if index + 2 < len(body) and body[index + 1] == "-" and ord(low) <= ord(body[index + 2]):
            chars.extend(chr(code) for code in range(ord(low), ord(body[index + 2]) + 1))
            index += 3
            continue
        chars.append(low)
        index += 1
    return chars


_SENSITIVE_LITERALS = tuple(sorted({
    max(re.split(r"[*?]", pattern.casefold()), key=len)
    for pattern in SENSITIVE_NAMES + SENSITIVE_PATHS + SENSITIVE_DIRS
}))


def _positions(text: str) -> list[set[str]]:
    positions = []
    for ch in text:
        folded = ch.casefold()
        positions.extend({c, "/"} if c == "\\" else {c} for c in folded)
    return positions


def _spans_leave_a_bracket(word: str, spans: list[tuple[int, int, str]]) -> bool:
    cursor = 0
    for start, end, _body in spans:
        if "[" in word[cursor:start]:
            return True
        cursor = end
    return "[" in word[cursor:]


def _may_name_sensitive(word: str) -> bool:
    spans = _bracket_class_spans(word)
    if _GLOB.search(word) or _spans_leave_a_bracket(word, spans) or any(
            body[:1] in "!^" or "[" in body for _start, _end, body in spans):
        return True
    positions: list[set[str]] = [{"/"}]
    cursor = 0
    members_seen = 0
    for start, end, body in spans:
        positions.extend(_positions(word[cursor:start]))
        chars: set[str] = set()
        members = _bracket_class_chars(body)
        members_seen += len(members)
        if members_seen > _BRACKET_EXPANSION_LIMIT:
            return True
        for ch in members:
            folded = ch.casefold()
            if len(folded) != 1:
                return True
            chars.add(folded)
            if folded == "\\":
                chars.add("/")
        positions.append(chars)
        cursor = end
    positions.extend(_positions(word[cursor:]))
    present = set().union(*positions)
    return any(_spells(positions, literal) for literal in _SENSITIVE_LITERALS if present.issuperset(literal))


def _spells(positions: list[set[str]], literal: str) -> bool:
    ahead: list[set[int]] = [set() for _ in range(len(positions) + 2)]
    for index, chars in enumerate(positions):
        for offset in ahead[index] | {0}:
            ch = literal[offset]
            if ch not in chars:
                continue
            if offset + 1 == len(literal):
                return True
            ahead[index + 1].add(offset + 1)
            if ch == "/":
                ahead[index + 1].add(offset)
                if index + 1 < len(positions) and "." in positions[index + 1]:
                    ahead[index + 2].add(offset)
    return False


def _expand_bracket_classes(word: str) -> list[str]:
    classes = _bracket_class_spans(word)
    if not classes:
        return []
    _bracket_expansion_size(word)
    expanded = []
    for combination in itertools.product(*(_bracket_class_chars(body) for _start, _end, body in classes)):
        result = []
        cursor = 0
        for (start, end, _body), ch in zip(classes, combination):
            result.append(word[cursor:start])
            result.append(ch)
            cursor = end
        result.append(word[cursor:])
        expanded.append("".join(result))
    return expanded


def paths_in_command(command: str) -> list[str]:
    found: list[str] = []
    for word in _WORD_SEPARATORS.split(_mask_url_spans(command)):
        if not word or word.startswith("-") or not any(c in word for c in "/._"):
            continue
        found.append(word)
        if any(glob in word for glob in "*?["):
            if not _is_url_remainder(word):
                unglobbed = _GLOB.sub("", word)
                if unglobbed and unglobbed != word:
                    found.append(unglobbed)
                if _bracket_class_spans(word) and _may_name_sensitive(word):
                    found.extend(_expand_bracket_classes(word))
    return found


def _bracket_class_word_refusal(word: str) -> str:
    return (f"keyfence blocked {word}: it carries so many bracket classes that "
            f"deciding whether it names a secret file would take too long to be a "
            f"guard. Write the path without a character class.")


def _refusal_for_too_many_bracket_classes(command: str) -> str | None:
    total = 0
    chars = 0
    for word in _WORD_SEPARATORS.split(_mask_url_spans(command)):
        if not word or word.startswith("-") or not any(c in word for c in "/._"):
            continue
        if _is_url_remainder(word) or not _bracket_class_spans(word):
            continue
        try:
            paths = _bracket_expansion_size(word)
        except _ExpansionTooWide:
            return _bracket_class_word_refusal(word)
        except _ExpansionTooLarge:
            if _may_name_sensitive(word):
                return _bracket_class_word_refusal(word)
        else:
            total += paths
            chars += paths * _expanded_bracket_length(word)
        if total > _BRACKET_TOTAL_LIMIT:
            return (f"keyfence blocked this command: its bracket classes expand to more than "
                    f"{_BRACKET_TOTAL_LIMIT} paths, so deciding whether one names a secret file "
                    f"would take too long to be a guard. Write the paths without character classes.")
        if chars > _BRACKET_EXPANSION_CHAR_BUDGET:
            return (f"keyfence blocked this command: its bracket classes expand to more than "
                    f"{_BRACKET_EXPANSION_CHAR_BUDGET} characters, so deciding whether one names a secret file "
                    f"would take too long to be a guard. Write the paths without character classes.")
    return None


_DUMP_WORD_LIMIT = 32
_ARG_CHAR = r"[^\s;&|()<>`]"
_ENV_VALUE_OPTION = r"(?:-u|--unset|-C|--chdir)(?!" + _ARG_CHAR + r")"
_ENV_WORD = (
    r"\s+(?:" + _ENV_VALUE_OPTION + r"(?:\s+" + _ARG_CHAR + r"+|(?!\s+" + _ARG_CHAR + r"))"
    r"|(?!" + _ENV_VALUE_OPTION + r")-" + _ARG_CHAR + r"*|[A-Za-z_]\w*=" + _ARG_CHAR + r"*)")
_PRINTENV_WORD = r"\s+-" + _ARG_CHAR + r"*"


def _nothing_but(word: str) -> str:
    return (f"(?:(?:{word}){{1,{_DUMP_WORD_LIMIT}}}{_DUMP_END}"
            f"|(?:{word}){{{_DUMP_WORD_LIMIT + 1}}})")


_OPTION_DUMPS = re.compile(
    _START + r"[\"']?(?:env[\"']?" + _nothing_but(_ENV_WORD)
    + r"|printenv[\"']?" + _nothing_but(_PRINTENV_WORD) + r")", re.MULTILINE)
_SEGMENT_END = re.compile(r"[;|\n]|(?<!>)&(?!>)")
_SUBSTITUTION_END = re.compile(r"[)`]")
_ANCHOR = re.compile(r"[;&|(`{\n]|\b(?:then|do|else)\b", re.IGNORECASE)
_GH_AUTH_STATUS = re.compile(_START + r"gh\s+auth\s+status\b", re.IGNORECASE)
_OP_FORMAT_JSON = re.compile(r"(?<![\w])OP_FORMAT=(?:[\"'])?json(?:[\"'])?(?!\w)", re.IGNORECASE)
_OP_ITEM_GET = re.compile(r"(?<!\w)op" + _O + r"\s+item\s+get\b", re.IGNORECASE)
_SHORT_OPTION_WITH_T = re.compile(r"[\s\"']-[a-su-z]*t", re.IGNORECASE)


def _shows_the_gh_token(segments: list[str]) -> bool:
    for segment in segments:
        if _SHORT_OPTION_WITH_T.search(segment):
            status = _GH_AUTH_STATUS.search(segment)
            if status and _SHORT_OPTION_WITH_T.search(segment, status.end()):
                return True
    return False


def _op_item_get_as_json(command: str) -> bool:
    return bool(_OP_FORMAT_JSON.search(command) and _OP_ITEM_GET.search(command))


def _found_after(positions: list[int], start: int, stop: int) -> bool:
    index = bisect.bisect_left(positions, start)
    return index < len(positions) and positions[index] < stop


def _heads(regex, command: str, use_end: bool = False):
    position = 0
    while match := regex.search(command, position):
        yield match
        position = match.end() if use_end else match.start() + 1


def _segment_end(ends: list[int], start: int, length: int) -> int:
    index = bisect.bisect_right(ends, start)
    return ends[index] if index < len(ends) else length


def _line_end(lines: list[int], start: int, length: int) -> int:
    index = bisect.bisect_left(lines, start)
    return lines[index] if index < len(lines) else length


def _prints_a_named_variable(command: str, ends: list[int]) -> bool:
    length = len(command)
    refs = [m.start() for m in _SECRET_VAR_REF.finditer(command)]
    for match in _heads(_NAMED_DUMP, command, use_end=True):
        if not match.group("echo"):
            return True
        if _PRINTENV_NAME.search(command, match.start(), match.end()):
            return True
        word = _ECHO_WORD.search(command, match.start(), match.end())
        start = word.end() if word else match.end()
        if _found_after(refs, start, _segment_end(ends, match.end(), length)):
            return True
    for match in _HERESTRING.finditer(command):
        if _found_after(refs, match.end(), _segment_end(ends, match.end(), length)):
            return True
    return False


def _comment_starts(command: str, ends: list[int], restart: bool) -> tuple[list[int], set[int]]:
    close = ""
    escapes = False
    positions = []
    unbalanced = set()
    index = 0
    seg = 0
    past = 0
    boundary = ends[0] if ends else len(command)
    while index < len(command):
        if restart and index >= boundary:
            if close:
                unbalanced.add(seg)
            close = ""
            escapes = False
            seg += 1
            past += 1
            boundary = ends[past] if past < len(ends) else len(command)
        char = command[index]
        if close:
            if escapes and char == "\\":
                index += 2
                continue
            if char == close:
                close = ""
        elif char == "'":
            close, escapes = "'", False
        elif char == '"':
            close, escapes = '"', True
        elif char == "$" and command[index + 1:index + 2] == "'":
            close, escapes = "'", True
            index += 1
        elif char == "\\":
            index += 1
        elif char == "#" and command[index - 1:index] in (
                "", " ", "\t", "\n", ";", "&", "|", "(", ")", "`"):
            positions.append(index)
            newline = command.find("\n", index)
            index = len(command) if newline < 0 else newline
            continue
        index += 1
    if close:
        unbalanced.add(seg)
    return positions, unbalanced


def _secret_command(command: str, lines: list[int], ends: list[int]):
    length = len(command)
    tails = {name: [m.start() for m in tail.finditer(command)] for name, tail in _TAIL_OF_HEAD.items()}
    only_names = [m.start() for m in _ONLY_NAMES.finditer(command)]
    comment_state: tuple[list[int], set[int]] | None = None

    def prints(match) -> bool:
        nonlocal comment_state
        end = match.end()
        head = next((name for name in _TAIL_OF_HEAD if match.group(name) is not None), None)
        if head is not None:
            return _found_after(tails[head], end, _line_end(lines, end, length))
        if match.group("doppler") is not None:
            if comment_state is None:
                per_command = _comment_starts(command, ends, True)
                whole_line = _comment_starts(command, ends, False)
                comment_state = (sorted(set(per_command[0] + whole_line[0])),
                                 per_command[1] if whole_line[1] else set())
            comments, unbalanced = comment_state
            stop = _segment_end(ends, end, length)
            index = bisect.bisect_left(comments, match.start("cmd"))
            if index < len(comments) and comments[index] < stop:
                stop = comments[index]
            redirect = command.find("&", end, stop)
            if redirect != -1 and (closed := _SUBSTITUTION_END.search(command, redirect, stop)):
                stop = closed.start()
            return bool(_DOPPLER_DUMP.match(command, end)) or (
                bisect.bisect_right(ends, match.start("cmd")) in unbalanced) or not _found_after(
                only_names, end, stop)
        return True

    seen = set()
    printing = None
    starts: list[int] = []
    readings = 0
    anchors = [m.start() for m in _ANCHOR.finditer(command)]
    position = 0
    while match := _SECRET_COMMANDS.search(command, position):
        end_of_prefix = match.start("cmd")
        if prints(match):
            return match
        if end_of_prefix in seen:
            position = end_of_prefix + 1
            continue
        seen.add(end_of_prefix)
        stop = _line_end(lines, end_of_prefix, length)
        inner = _SECRET_IN_PREFIX.search(command, match.start(), stop)
        while inner is not None and inner.start() < end_of_prefix:
            if prints(inner):
                return inner
            inner = _SECRET_IN_PREFIX.search(command, inner.start() + 1, stop)
        if _AWS_VAULT.search(command, match.start(), end_of_prefix):
            if printing is None:
                printing = [m for m in _heads(_SECRET_IN_PREFIX, command) if prints(m)]
                starts = [m.start() for m in printing]
            for later in printing[bisect.bisect_right(starts, end_of_prefix):]:
                if later.start() >= stop:
                    break
                if readings == _OPTION_LIMIT:
                    return later
                readings += 1
                if _READING.match(command, match.start(), later.start()):
                    return later
        index = bisect.bisect_right(anchors, match.start())
        anchor = anchors[index] if index < len(anchors) else length
        position = anchor if anchor < end_of_prefix else end_of_prefix + 1
    return None


def refusal_for_command(command: str) -> str | None:
    dump = [m for m in _DUMP_COMMANDS.finditer(command)
            if not _FUNCTION_OPTION.search(m.group("opts") or "")]
    ends = [m.end() for m in _SEGMENT_END.finditer(command)]
    if (dump or _PROC_ENVIRON.search(command) or _prints_a_named_variable(command, ends)
            or ("env" in command and _OPTION_DUMPS.search(command))):
        return "it prints environment variables that hold the secrets keyfence protects"
    if _shows_the_gh_token(_SEGMENT_END.split(command)):
        return "`gh auth status -t` prints secret values"
    if _op_item_get_as_json(command):
        return "`OP_FORMAT=json op item get` prints secret values"
    m = _secret_command(command, [m.start() for m in _NEWLINE.finditer(command)], ends)
    if m:
        return f"`{m.group('cmd')}` prints secret values"
    m = _UNCHECKED_COMMANDS.search(command)
    if m:
        return (f"this `{m.group('cmd')}` command has more options or characters than keyfence reads "
                f"({_OPTION_LIMIT} options, {_SEGMENT_SCAN_LIMIT} characters), so it cannot tell whether "
                "the command prints secret values")
    return None


def decide(payload: dict) -> str | None:
    tool = str(payload.get("tool_name", "")).lower()
    tool_input = payload.get("tool_input") or {}
    if tool in FILE_TOOLS:
        path = next((tool_input.get(key) for key in PATH_KEYS if tool_input.get(key)), "")
        if path and is_sensitive(path):
            return _reason(path)
        return None
    if tool in GREP_TOOLS:
        values = [str(value) for value in (tool_input.get("path"), tool_input.get("glob")) if value]
        oversized = _refusal_for_too_many_bracket_classes(" ".join(values))
        if oversized:
            return oversized
        for value in values:
            if any(is_sensitive(path) for path in (value, *paths_in_command(value))):
                return _reason(value)
        return None
    if tool in SHELL_TOOLS:
        command = tool_input.get("command") or ""
        oversized = _refusal_for_too_many_bracket_classes(command)
        if oversized:
            return oversized
        for path in paths_in_command(command):
            if is_sensitive(path):
                return _reason(path)
        why = refusal_for_command(command)
        if why:
            return (f"keyfence blocked this command: {why}. Secrets must not enter the model "
                    "context. Ask the user to run it themselves if the output is needed.")
    return None


UNREADABLE = ("keyfence blocked this call because it could not read the tool call: stdin must hold "
              "one JSON object with tool_name and tool_input. Refusing rather than letting it through; "
              "if this keeps happening, check the agent integration and `keyfence doctor`.")


def _reason(path: str) -> str:
    return (f"keyfence blocked access to {path}: files like this hold secrets and must not "
            "enter the model context. If you need a value from it, ask the user to run the "
            "command themselves, or have them register it with `keyfence import` so it is "
            "protected in transit.")


def _read_hook_input(stdin) -> str:
    if stdin is not None:
        return stdin.read()
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is None:
        return sys.stdin.read()
    return buffer.read().decode("utf-8")


def run_hook(stdin=None, stderr=None) -> int:
    stderr = stderr or sys.stderr
    try:
        try:
            payload = json.loads(_read_hook_input(stdin))
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            print(UNREADABLE, file=stderr)
            return 2
        reason = decide(payload)
        if reason:
            print(reason, file=stderr)
            return 2
        return 0
    except BaseException as exc:
        print(f"keyfence blocked this call because its guard crashed: {type(exc).__name__}", file=stderr)
        return 2


def settings_path(project: bool, cwd: Path | None = None) -> Path:
    if project:
        return (cwd or Path.cwd()) / ".claude" / "settings.json"
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR", "").strip()
    base = Path(config_dir).expanduser() if config_dir else Path.home() / ".claude"
    return base / "settings.json"


def _entry_hooks(entry) -> list:
    nested = entry.get("hooks") if isinstance(entry, dict) else None
    return [hook for hook in nested if isinstance(hook, dict)] if isinstance(nested, list) else []


def _is_ours(entry, fields: dict | None = None) -> bool:
    return any(_is_our_hook(h, fields) for h in _entry_hooks(entry))


def _names_our_entry(entry) -> bool:
    return any(_names_our_hook(h) for h in _entry_hooks(entry))


def _remove_our_hooks(entries: list, fields: dict | None = None) -> tuple[list, bool]:
    kept = []
    removed = False
    for entry in entries:
        nested = entry.get("hooks") if isinstance(entry, dict) else None
        if not isinstance(nested, list):
            kept.append(entry)
            continue
        remaining = [hook for hook in nested if not (isinstance(hook, dict) and _is_our_hook(hook, fields))]
        if len(remaining) == len(nested):
            kept.append(entry)
            continue
        removed = True
        if remaining:
            updated = dict(entry)
            updated["hooks"] = remaining
            kept.append(updated)
    return kept, removed


def _read_settings(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} does not hold a JSON object; fix it, then run this again")
    for section, keys in (("hooks", ("PreToolUse", "UserPromptSubmit")), ("permissions", ("deny",))):
        value = data.get(section, {})
        if not isinstance(value, dict):
            raise ValueError(f"{section} in {path} is not an object; fix it, then run this again")
        for key in keys:
            if not isinstance(value.get(key, []), list):
                raise ValueError(f"{section}.{key} in {path} is not a list; fix it, then run this again")
    for index, entry in enumerate(data.get("hooks", {}).get("PreToolUse", [])):
        key = f"hooks.PreToolUse[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{key} in {path} is not an object; fix it, then run this again")
        if not isinstance(entry.get("hooks"), list):
            raise ValueError(f"{key}.hooks in {path} is not a list; fix it, then run this again")
        for position, hook in enumerate(entry["hooks"]):
            if not isinstance(hook, dict):
                raise ValueError(f"{key}.hooks[{position}] in {path} is not an object; fix it, then run this again")
    return data


def added_rules_path(path: Path) -> Path:
    return path.with_name("keyfence-deny-rules.json")


def _added_rules(path: Path) -> list[str] | None:
    try:
        rules = json.loads(added_rules_path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    if not isinstance(rules, list) or not all(isinstance(rule, str) for rule in rules):
        return None
    return rules


class Removal(NamedTuple):
    hook: bool
    rules: int
    unrecorded: list[str]

    @property
    def changed(self) -> bool:
        return self.hook or self.rules > 0


def install(path: Path, command: str | None = None) -> bool:
    fields = _hook_fields(command)
    data = _read_settings(path)
    pre = data.setdefault("hooks", {}).setdefault("PreToolUse", [])
    prompt = data.setdefault("hooks", {}).setdefault("UserPromptSubmit", [])
    deny = data.setdefault("permissions", {}).setdefault("deny", [])
    changed = False
    if not any(_only_ours(e, fields) for e in pre):
        pre[:] = _remove_our_hooks(pre, fields)[0]
        pre.append({
            "matcher": HOOK_MATCHER,
            "hooks": [{"type": "command", **fields, "timeout": 10, "onFailure": "block"}],
        })
        changed = True
    elif _sync_command(pre, fields) | _sync_matcher(pre, fields):
        changed = True
    if not any(_is_ours(e, fields) for e in prompt):
        prompt.append({
            "hooks": [{"type": "command", **fields, "timeout": 10, "onFailure": "block"}],
        })
        changed = True
    elif _sync_command(prompt, fields):
        changed = True
    previous = _added_rules(path) or []
    stale = [rule for rule in previous if rule in STALE_DENY_RULES]
    if any(rule in stale for rule in deny):
        deny[:] = [rule for rule in deny if rule not in stale]
        changed = True
    missing = [rule for rule in DENY_RULES if rule not in deny]
    if missing:
        deny.extend(missing)
        changed = True
    if changed:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if missing or stale:
        recorded = (set(previous) - set(stale)) | set(missing)
        added_rules_path(path).write_text(json.dumps(sorted(recorded), indent=2) + "\n", encoding="utf-8")
    return changed


def uninstall(path: Path, force: bool = False) -> Removal:
    if not path.exists():
        return Removal(False, 0, [])
    data = _read_settings(path)
    pre = data.get("hooks", {}).get("PreToolUse", [])
    prompt = data.get("hooks", {}).get("UserPromptSubmit", [])
    kept_pre, removed_pre = _remove_our_hooks(pre)
    kept_prompt, removed_prompt = _remove_our_hooks(prompt)
    deny = data.get("permissions", {}).get("deny", [])
    recorded = _added_rules(path)
    ours = tuple(recorded or ())
    unrecorded = []
    if force:
        ours += DENY_RULES + STALE_DENY_RULES
    kept_deny = [rule for rule in deny if rule not in ours]
    if not force:
        unrecorded = [rule for rule in kept_deny if rule in DENY_RULES + STALE_DENY_RULES]
    if force or recorded is not None:
        added_rules_path(path).unlink(missing_ok=True)
    result = Removal(
        removed_pre or removed_prompt,
        len(deny) - len(kept_deny),
        unrecorded
    )
    if not result.changed:
        return result
    if "hooks" in data:
        data["hooks"]["PreToolUse"] = kept_pre
        if not kept_pre:
            del data["hooks"]["PreToolUse"]
        data["hooks"]["UserPromptSubmit"] = kept_prompt
        if not kept_prompt:
            del data["hooks"]["UserPromptSubmit"]
        if not data["hooks"]:
            del data["hooks"]
    if "permissions" in data:
        data["permissions"]["deny"] = kept_deny
        if not kept_deny:
            del data["permissions"]["deny"]
        if not data["permissions"]:
            del data["permissions"]
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    sys.exit(run_hook())

from __future__ import annotations

import bisect
import fnmatch
import itertools
import json
import os
import re
import shutil
import string
import sys
import sysconfig
from collections.abc import Sequence
from functools import lru_cache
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
ORDINARY_NAMES = (
    "main", "app", "index", "data", "notes", "src", "test", "docs", "build", "dist", "utils",
    "scripts", "static", "templates", "common", "core", "client", "server", "config", "settings",
    "Makefile", "Dockerfile", "LICENSE", "README", "CHANGELOG", "NOTICE",
    "main.py", "app.py", "setup.py", "config.py", "settings.py", "utils.py", "core.py", "test_app.py",
    "index.js", "common.js", "client.js", "package.json", "data.json", "notes.txt", "README.md",
    "styles.css", "logo.svg", "photo.jpg", "report.pdf", "server.go", "main.rs", "notes.md",
    ".gitignore", ".dockerignore", ".gitattributes", ".gitmodules", ".python-version", ".flake8",
    ".coveragerc", ".pre-commit-config.yaml", ".gitkeep",
)
SAFE_ENV_NAMES = tuple(name for name in SAFE_NAMES if name.startswith(".env"))
FILE_TOOLS = {"read", "edit", "write", "multiedit", "notebookedit"}
GREP_TOOLS = {"grep"}
_JOINERS = {"bash": ("\\",), "powershell": ("\\", "`")}
SHELL_TOOLS = frozenset(_JOINERS)
_ARITHMETIC_JOINERS = frozenset({"\\"})
PATH_KEYS = ("file_path", "notebook_path", "path")
_WORD_SEPARATORS = re.compile(r"""[\s;&|()`<>"'=,:]+""")
_URL_WITH_SCHEME = re.compile(r"""(?<![A-Za-z0-9+.-])(?:https?|ftps?|wss?)://[^\s;&|()<>"']*""", re.IGNORECASE)
_GLOB = re.compile(r"[*?]+")
_BRACKET_EXPANSION_LIMIT = 10000
_BRACKET_EXPANSION_CHAR_BUDGET = 1_000_000
_BRACKET_TOTAL_LIMIT = 50000
_LONG_OPTION = r"--[\w-]+(?:=\S*)?"
_VALUE_ANCHOR_LIMIT = 16
_VALUE_DEPTH = 3
_PAREN_DEPTH = 4
_PLAIN_RUN = r"(?:[^\s\"'\\;&|()<>`{$]+)?"
_SINGLE_QUOTED = r"'[^']*'"
_ANSI_C_QUOTED = r"\$'(?:[^'\\]|\\[\s\S])*'"
_DQ_PLAIN = r"[^\"\\$]|\\[\s\S]|\$(?!\()"
_DQ_LITERAL = rf"\"(?:[^\"\\]|\\[\s\S])*\""
_DQ_UNCLOSED_SUB = rf"\"(?:{_DQ_PLAIN})*\$\([^\"\\]*\""


def _double_quoted(depth):
    plain = _DQ_PLAIN
    if depth:
        plain += rf"|{_command_substitution(depth - 1)}"
    return rf"\"(?:{plain})*\""


def _command_substitution(depth):
    body = (_parens(_PAREN_DEPTH) + "|" + _SINGLE_QUOTED + "|" + _ANSI_C_QUOTED + "|"
            + _double_quoted(depth) + r"|\\[\s\S]|[^()$\"'\\]|\$(?!')")
    return rf"\$\((?:{body})*\)"


def _parens(depth):
    body = (rf"{_ANSI_C_QUOTED}|{_SINGLE_QUOTED}|{_DQ_LITERAL}|\\[\s\S]"
            rf"|[^()\"'\\$]|\$(?!')")
    if depth:
        body = _parens(depth - 1) + "|" + body
    return rf"\((?:{body})*\)"


_VALUE_PIECE = (rf"{_double_quoted(_VALUE_DEPTH)}|{_SINGLE_QUOTED}|{_ANSI_C_QUOTED}|"
                rf"{_command_substitution(_VALUE_DEPTH)}|{_DQ_UNCLOSED_SUB}"
                r"|\\[^;&|()<>`{]|\$(?![{'(])")
_VALUE = rf"{_PLAIN_RUN}(?:(?=[\"'$\\])(?:{_VALUE_PIECE}){_PLAIN_RUN})*"
_VALUE_ANCHOR = r"\$\{(?:[^{}]|\{[^{}]*\})*\}|\([^()]*\)|[`{$]|\\[;&|()<>`{]"
_REDIRECT_OPERATOR = r"(?:&>>?|>\||[<>]{1,3})&?"
_AMPERSAND_SEPARATOR = r"(?<!>)&(?!>)"
_PIPE_SEPARATOR = r"(?<!>)\|"
_VALUE_ANCHOR_OR_REDIRECT = _VALUE_ANCHOR + rf"|{_REDIRECT_OPERATOR}"
_ANCHORED_VALUE = rf"{_VALUE}(?:(?:{_VALUE_ANCHOR_OR_REDIRECT}){_VALUE}){{0,{_VALUE_ANCHOR_LIMIT}}}"
_ASSIGNMENT_VALUE = rf"(?=(?P<kf_value>{_ANCHORED_VALUE}(?:[\"'()]\S*)?))(?P=kf_value)"
_REDIRECT_HEAD = rf"(?:\d*|\{{[A-Za-z_]\w*\}}){_REDIRECT_OPERATOR}(?:[^\S\n]+(?![<>&](?!\())|(?:(?<=[<>]{{3}})|(?<=[&|]))(?=[<>]\()|(?![<>&]))(?=\S)"
_REDIRECT_TARGET_SCAN = (r"(?:[^\s`;&|(\\\"'$]|(?<=>)\||&(?=>)|(?<=>)&(?!>)|\\[^;&|()<>`{]"
                         r"|\"(?:[^\"\\]|\\[\s\S])*\"|'[^']*'|\$'(?:[^'\\]|\\[\s\S])*'"
                         r"|(?:(?<=[<>])|\$)\((?:[^()]|\([^()]*\))*\)|\$\{(?:[^{}]|\{[^{}]*\})*\}|\$(?![('{]))*?")
_REDIRECT_TARGET_GUARD = rf"(?![{{])(?!{_REDIRECT_TARGET_SCAN}(?:`|\\[;&|()<>`{{]|(?<!\$)\{{|\b(?:then|do|else)\b))"


def _redirect_body(name, tag=""):
    group = f"kf_redirect_{name}{tag}"
    return rf"{_REDIRECT_HEAD}{_REDIRECT_TARGET_GUARD}(?=(?P<{group}>{_ANCHORED_VALUE}))(?P={group})"


_AWS_VAULT_WORDS = 16
_PREFIX_WORD = (r"(?:sudo|xargs|nohup|time|nice|exec|env|timeout|doas|stdbuf|command|builtin|eval"
                r"|(?:ba|da|k|z)?sh|aws-vault|[A-Za-z_]\w*=\S*)")
_WRAPPER_PATH = r"(?:(?:/[\w.-]+)*/)?"
_WRAPPER_WORD_PLAIN = (r"(?:sudo|xargs|nohup|time|nice|exec)\s|(?:command|builtin|eval|env|doas|stdbuf|aws-vault\s+exec"
                       r"|[A-Za-z_]\w*=[^\s\"'\\;&|()<>`{$]*)\s+[^-\s]|timeout\s+[^-\s\d]")
_WRAPPER_WORD = _WRAPPER_WORD_PLAIN + "|" + _REDIRECT_HEAD + _REDIRECT_TARGET_GUARD
_WRAPPER_VALUE = rf"{_WRAPPER_WORD}|(?:ba|da|k|z)?sh\s+-\w*c\s+(?:{_WRAPPER_WORD})"
_VALUE_END = r"(?:(?=\s+-)|(?!\s+-)(?<![;&|(`{])(?<!\bthen)(?<!\bdo)(?<!\belse))"


_WRAPPER_COMMAND = r"(?:sudo|xargs|nohup|time|nice|exec)"
_WRAPPER_OPTION = r"\s+-\S+"
_WRAPPER_OPTION_VALUE = rf"\s+(?!{_WRAPPER_VALUE})[^-\s]\S*{_VALUE_END}"
_SHELL = r"(?:ba|da|k|z)?sh"
_SHELL_OPTION = r"-\S+\s+"
_SHELL_COMMAND = r"-\w*c\s+"
_ASSIGNMENT_PREFIX = rf"[A-Za-z_]\w*={_ASSIGNMENT_VALUE}"
_ENV_SPLIT = r"\s+(?:-S\s*|--split-string[=\s])[\"']"
_AWS_VAULT_EXEC = r"aws-vault\s+exec\s+"
_AWS_VAULT_WORD = rf"(?!--[^\S\n])(?!{_PREFIX_WORD}(?![\w-])|{_REDIRECT_HEAD})\S+[^\S\n]+"
_REDIRECT_OPTION_VALUE = rf"\s+(?!\d+[<>]|{_WRAPPER_VALUE})[^-\s<>&]\S*{_VALUE_END}"


def _env_prefix(body):
    return (rf"env(?=(?P<kf_env>(?:\s+-[uC]\s+\S+|\s+--(?:unset|chdir)(?:[=\s]\S+)?"
            rf"|\s+--(?!split-string\b)[\w-]+(?:=\S*)?|\s+-(?!S\b)\w+|\s+{body('env')})*))(?P=kf_env)")


def _runner_prefixes(body):
    return (rf"timeout(?=(?P<kf_timeout>(?:\s+\d+(?:\.\d+)?[smhd]?(?![<>])|\s+-s\s+\S+"
            rf"|\s+--(?:signal|kill-after)(?:[=\s]\S+)?|\s+{_LONG_OPTION}|\s+-\w+|\s+--(?=\s)"
            rf"|\s+{body('timeout')})*))(?P=kf_timeout)",
            rf"doas(?=(?P<kf_doas>(?:\s+-[aCu]\s+\S+|\s+{_LONG_OPTION}|\s+-\w+|\s+{body('doas')})*))(?P=kf_doas)",
            rf"stdbuf(?=(?P<kf_stdbuf>(?:\s+-[oie]\s+\S+|\s+--(?:input|output|error)(?:[=\s]\S+)?"
            rf"|\s+{_LONG_OPTION}|\s+-\w+|\s+{body('stdbuf')})*))(?P=kf_stdbuf)")


_BLANKS = r"[^\S\n]+"
_COVER_SPECIAL = r"\s\"'\\;&|()<>`{$"
_COVER_LEAD = (rf"(?=\s+(?!{_WRAPPER_WORD_PLAIN}|{_SHELL}\s+-\w*c\s+(?:{_WRAPPER_WORD_PLAIN}|[\d{{<>&]))"
               rf"\S+(?!\S){_VALUE_END})")
_COVER_WORD = rf"(?!{_PREFIX_WORD}(?!\S))[^-{_COVER_SPECIAL}][^{_COVER_SPECIAL}]*(?!\S)(?<!\bthen)(?<!\bdo)(?<!\belse)"
_COVER_TAKEN = rf"{_BLANKS}(?:-\S+(?!\S)|{_COVER_WORD})"
_COVER_REDIRECT = rf"{_BLANKS}\d*{_REDIRECT_OPERATOR}[\w./-]+(?!\S)"
_COVER_END = rf"(?:(?={_BLANKS}--{_BLANKS}(?!\s))|(?!\s+--(?!\S))){_BLANKS}(?!\s)"
_COVER_ASSIGNMENT_PIECE = (r"[^\s\"'\\;&|()<>`{$]|'[^\s']*'|\"[^\s\"\\$`]*\"|\$\([^\s()\"'`$\\]*\)|\$\{[^\s{}]*\}"
                           r"|\$(?![{'(])|[`{]|\([^\s()]*\)")


def _cover_runner(word, short, longs="", long_guard="", short_guard="", flag="", items=(), stops="", end=""):
    taking = rf"-[{short}](?=\s+\S)"
    found = []
    if longs:
        taking = rf"(?:{taking}|--(?:{longs})(?=\s\S))"
        found.append(rf"--(?:{longs})(?:=\S+|(?![=\s]\S))")
        long_guard += rf"(?!{longs})"
    found = [taking + _COVER_TAKEN, *found, rf"--{long_guard}[\w-]+(?:=\S*)?(?!\S)",
             rf"-{short_guard}(?![{short}]\s+\S)\w+(?!\S){flag}", *items]
    return (rf"{word}(?:{_BLANKS}(?:{'|'.join(found)})|{_COVER_REDIRECT})*"
            rf"(?!\s+(?:-(?!-(?!\S)){stops}|[\d{{<>&])){end}{_COVER_END}")


_COVERED = _COVER_LEAD + r"\s+(?:" + "|".join((
    _cover_runner("env", "uC", "unset|chdir", r"(?!split-string\b)", r"(?!S\b)",
                  end=rf"(?!(?:\s+--)?{_ENV_SPLIT})"),
    _cover_runner("timeout", "s", "signal|kill-after", items=(r"--(?=\s)",), stops=r"|\d|--(?=\s)",
                  flag=rf"(?:{_BLANKS}(?=\d+(?:\.\d+)?[smhd]?(?![<>\S])){_COVER_WORD})?"),
    _cover_runner("doas", "aCu"),
    _cover_runner("stdbuf", "oie", "input|output|error"),
    rf"command(?!\S)(?![^\S\n]*\n)(?:(?!\s+-p\s)|(?={_BLANKS}-p{_BLANKS}(?!\s)))",
    rf"(?:builtin|eval)(?={_BLANKS}-)",
    rf"{_SHELL}(?:{_BLANKS}-\S+)*{_BLANKS}(?=[^-\s\"'])",
    rf"aws-vault{_BLANKS}exec(?![^\S\n]*\n)(?:{_BLANKS}-\S+(?!\S)(?:{_BLANKS}{_COVER_WORD})?)*"
    rf"(?!{_BLANKS}(?!--[^\S\n])(?!{_PREFIX_WORD}(?![\w-])|{_REDIRECT_HEAD})\S+{_BLANKS})",
    rf"[A-Za-z_]\w*=(?:{_COVER_ASSIGNMENT_PIECE})*(?!\S){_BLANKS}(?!\s)",
)) + ")"


def _redirect_unit(body, tag="", covered=True):
    redirect = body("prefix", tag)
    if redirect == "(?!)":
        return ""
    value = rf"(?:{_REDIRECT_OPTION_VALUE}|(?!{_COVERED}))" if covered else rf"(?:{_REDIRECT_OPTION_VALUE})?"
    return rf"|{redirect}{_BLANKS}(?:-\S+{value}{_BLANKS})*"


def _last_unit(body):
    return (rf"{_WRAPPER_COMMAND}(?:{_WRAPPER_OPTION}(?:{_WRAPPER_OPTION_VALUE})?)*{_BLANKS}"
            + _redirect_unit(body, "_last", False))


def _prefix_unit(body):
    timeout, doas, stdbuf = _runner_prefixes(body)
    return (
        rf"{_WRAPPER_COMMAND}(?:{_WRAPPER_OPTION}(?:{_WRAPPER_OPTION_VALUE}|(?!{_COVERED})))*[^\S\n]+"
        rf"|(?:command(?:\s+-p)?|builtin|eval)\s+|"
        rf"{_SHELL}\s+(?:{_SHELL_OPTION})*{_SHELL_COMMAND}[\"']?|{_ASSIGNMENT_PREFIX}\s+"
        rf"|{_env_prefix(body)}(?:\s+--)?(?:\s+|{_ENV_SPLIT})"
        rf"|{timeout}(?:\s+--)?\s+"
        rf"|{doas}(?:\s+--)?\s+"
        rf"|{stdbuf}(?:\s+--)?\s+"
        rf"|{_AWS_VAULT_EXEC}(?:{_AWS_VAULT_WORD}){{0,{_AWS_VAULT_WORDS}}}"
        rf"(?:--[^\S\n]+)?" + _redirect_unit(body))


def _redirects_for(names):
    def body(name, tag=""):
        return _redirect_body(name, tag) if name in names else "(?!)"
    return body


_HEAD_PATH = r"(?:(?:/[\w.-]+)+/)?"
_ANCHOR_WORD = r"\b(?:then|do|else)\b"


def _starts(body):
    start_body = r"[^\S\n]*" + _WRAPPER_PATH + rf"(?:{_prefix_unit(body)})*(?:{_last_unit(body)})?" + _HEAD_PATH
    separators = r"(?:^|[;(`{]|" + _PIPE_SEPARATOR + "|" + _AMPERSAND_SEPARATOR + "|"
    return (separators + _ANCHOR_WORD + ")" + start_body,
            separators + r"(?<!\$)" + _ANCHOR_WORD + ")" + start_body)


_START, _EXPANSION_START = _starts(_redirect_body)
_PLAIN_STARTS = _starts(_redirects_for(()))
_OPTION_WRAPPERS = ("env", "timeout", "doas", "stdbuf")


class _RedirectAware:
    def __init__(self, build, flags=0, needs=None):
        self._build = build
        self._flags = flags
        self._needs = needs
        self._plain_regex = None
        self._compiled = {}
        self._last = (None, None)
        self._hidden_for = (None, None)
        self._head = None

    def _hidden(self, text) -> bytearray:
        if self._hidden_for[0] is not text:
            self._hidden_for = (text, _quote_hidden(text))
        return self._hidden_for[1]

    @property
    def _plain(self) -> re.Pattern:
        if self._plain_regex is None:
            self._plain_regex = re.compile(self._build(*_PLAIN_STARTS), self._flags)
        return self._plain_regex

    def names(self, text) -> frozenset:
        if ("<" in text or ">" in text) and (self._needs is None or self._needs(text)):
            lower = text.lower()
            return frozenset(("prefix",) + tuple(name for name in _OPTION_WRAPPERS if name in lower))
        return frozenset()

    def _for(self, text):
        if self._last[0] is text:
            return self._last[1]
        regex = self._plain
        names = self.names(text)
        if names:
            if names not in self._compiled:
                self._compiled[names] = re.compile(self._build(*_starts(_redirects_for(names))), self._flags)
            regex = self._compiled[names]
        self._last = (text, regex)
        return regex

    def head(self) -> tuple[bool, re.Pattern]:
        if self._head is None:
            pattern = self._build("\x00", "\x01")
            self._head = (pattern.startswith("\x01"), re.compile(pattern[1:], self._flags))
        return self._head

    def search(self, text, *bounds):
        regex = self._for(text)
        hidden = self._hidden(text)
        match = regex.search(text, *bounds)
        while match is not None and hidden[match.start()]:
            match = regex.search(text, match.start() + 1, *bounds[1:])
        return match

    def match(self, text, *bounds):
        match = self._for(text).match(text, *bounds)
        return None if match is not None and self._hidden(text)[match.start()] else match

    def finditer(self, text):
        position = 0
        while match := self.search(text, position):
            yield match
            position = match.end()


_CHAIN_SCAN_LENGTH = 1000
_CHAIN_SEPARATORS = re.compile(r"[;(`{\n]|" + _PIPE_SEPARATOR + "|" + _AMPERSAND_SEPARATOR)
_CHAIN_PREFIX_NAMES = ("assignment", "wrapper", "command", "builtin", "shell", "env", "runner", "aws_vault", "redirect")
_CHAIN_KEYWORDS = {
    "wrapper": ("sudo", "xargs", "nohup", "time", "nice", "exec"), "command": ("command",),
    "builtin": ("builtin", "eval"), "shell": ("bash", "dash", "ksh", "zsh", "sh"), "env": ("env",),
    "runner": ("timeout", "doas", "stdbuf"), "aws_vault": ("aws-vault",),
}
_CHAIN_FIRST = {first: ("assignment", *(name for name, words in _CHAIN_KEYWORDS.items()
                                        if any(word.startswith(first) for word in words)))
                for first in string.ascii_lowercase + "_"}
_CHAIN_FIRST.update((first, ("redirect",)) for first in string.digits + "{<>&")
_CHAIN_PIECES: dict[tuple[int, frozenset], dict] = {}


def _chain_pieces(flags: int, names: frozenset) -> dict:
    pieces = _CHAIN_PIECES.get((flags, names))
    if pieces is None:
        body = _redirects_for(names)
        sources = {
            "blanks": r"[^\S\n]+", "spaces": r"\s+", "segment": r"[\w.-]+", "anchor": _ANCHOR_WORD,
            "wrapper": _WRAPPER_COMMAND, "option": _WRAPPER_OPTION, "value": _WRAPPER_OPTION_VALUE,
            "command": r"command", "dash_p": r"\s+-p", "builtin": r"(?:builtin|eval)",
            "shell": _SHELL, "shell_option": _SHELL_OPTION, "shell_command": _SHELL_COMMAND,
            "assignment": _ASSIGNMENT_PREFIX, "env": _env_prefix(body), "env_split": _ENV_SPLIT,
            "dashes": r"\s+--", "runner": "|".join(_runner_prefixes(body)), "aws_vault": _AWS_VAULT_EXEC,
            "vault_word": _AWS_VAULT_WORD, "vault_dashes": r"--[^\S\n]+",
            "redirect": body("prefix") + r"[^\S\n]+", "redirect_option": r"-\S+",
            "redirect_value": _REDIRECT_OPTION_VALUE,
        }
        pieces = _CHAIN_PIECES[(flags, names)] = {name: re.compile(source, flags) for name, source in sources.items()}
    return pieces


class _ChainGraph:
    def __init__(self, text: str, pieces: dict):
        self.text = text
        self.pieces = pieces
        self.entries: dict[bool, dict[int, list]] = {False: {}, True: {}}
        self.links: dict = {}
        self.parents: dict = {}
        self.heads: dict[bool, list] = {}
        for start, after, expansion in self._starts():
            nodes = self._entry(after)
            self.entries[False].setdefault(start, []).extend(nodes)
            if expansion:
                self.entries[True].setdefault(start, []).extend(nodes)
        stack = [node for nodes in self.entries[False].values() for node in nodes]
        seen = self.links
        parents = self.parents
        while stack:
            node = stack.pop()
            if node not in seen:
                links = seen[node] = self._links(node)
                for link in links:
                    parents.setdefault(link, []).append(node)
                stack.extend(links)

    def _starts(self):
        text = self.text
        yield 0, 0, True
        for match in _CHAIN_SEPARATORS.finditer(text):
            if match.group() == "\n":
                yield match.end(), match.end(), True
            else:
                yield match.start(), match.end(), True
        for match in self.pieces["anchor"].finditer(text):
            yield match.start(), match.end(), match.start() == 0 or text[match.start() - 1] != "$"

    def _entry(self, after: int) -> list:
        blanks = self.pieces["blanks"].match(self.text, after)
        position = blanks.end() if blanks else after
        if self.text.startswith("/", position):
            return [position, ("wrapper_path", position)]
        return [position]

    def _after_space(self, position: int, links: list) -> None:
        space = self.pieces["spaces"].match(self.text, position)
        if space:
            links.append(space.end())

    def _with_dashes(self, position: int) -> list[int]:
        dashes = self.pieces["dashes"].match(self.text, position)
        return [position, dashes.end()] if dashes else [position]

    def _next_slash(self, slash: int) -> int:
        segment = self.pieces["segment"].match(self.text, slash + 1)
        if segment and self.text.startswith("/", segment.end()):
            return segment.end()
        return -1

    def _prefix(self, name: str, end: int, links: list) -> None:
        text = self.text
        pieces = self.pieces
        if name in ("assignment", "builtin"):
            self._after_space(end, links)
        elif name == "wrapper":
            links.append(("wrapper", end, False))
        elif name == "command":
            self._after_space(end, links)
            if dash_p := pieces["dash_p"].match(text, end):
                self._after_space(dash_p.end(), links)
        elif name == "shell":
            if space := pieces["spaces"].match(text, end):
                links.append(("shell", space.end()))
        elif name == "aws_vault":
            links.append(("vault", end, 0))
        elif name == "redirect":
            links.append(("redirect", end))
        else:
            for position in self._with_dashes(end):
                self._after_space(position, links)
                if name == "env" and (split := pieces["env_split"].match(text, position)):
                    links.append(split.end())

    def _links(self, node) -> list:
        text = self.text
        pieces = self.pieces
        links: list = []
        if isinstance(node, int):
            first = text[node:node + 1]
            if first == "/":
                links.append(("head_path", node))
            for name in _CHAIN_FIRST.get(first.lower(), ()) if first.isascii() else _CHAIN_PREFIX_NAMES:
                if match := pieces[name].match(text, node):
                    self._prefix(name, match.end(), links)
        elif node[0] == "wrapper_path":
            links.append(node[1] + 1)
            if (slash := self._next_slash(node[1])) >= 0:
                links.append(("wrapper_path", slash))
        elif node[0] == "head_path":
            if (slash := self._next_slash(node[1])) >= 0:
                links.append(("head", slash + 1))
                links.append(("head_path", slash))
        elif node[0] == "wrapper":
            _kind, position, after_option = node
            if match := pieces["option"].match(text, position):
                links.append(("wrapper", match.end(), True))
            if after_option and (match := pieces["value"].match(text, position)):
                links.append(("wrapper", match.end(), False))
            if match := pieces["blanks"].match(text, position):
                links.append(match.end())
        elif node[0] == "shell":
            position = node[1]
            if match := pieces["shell_command"].match(text, position):
                links.append(match.end())
                if text.startswith(("\"", "'"), match.end()):
                    links.append(match.end() + 1)
            if match := pieces["shell_option"].match(text, position):
                links.append(("shell", match.end()))
        elif node[0] == "redirect":
            position = node[1]
            links.append(position)
            if option := pieces["redirect_option"].match(text, position):
                ends = [option.end()]
                if value := pieces["redirect_value"].match(text, option.end()):
                    ends.append(value.end())
                for end in ends:
                    if blanks := pieces["blanks"].match(text, end):
                        links.append(("redirect", blanks.end()))
        elif node[0] == "vault":
            _kind, position, words = node
            links.append(position)
            if match := pieces["vault_dashes"].match(text, position):
                links.append(match.end())
            if words < _AWS_VAULT_WORDS and (match := pieces["vault_word"].match(text, position)):
                links.append(("vault", match.end(), words + 1))
        return links

    def _heads(self, expansion: bool) -> list:
        heads = self.heads.get(expansion)
        if heads is None:
            found: object = self.links
            if expansion and len(self.entries[True]) < len(self.entries[False]):
                found = set()
                stack = [node for nodes in self.entries[True].values() for node in nodes]
                while stack:
                    node = stack.pop()
                    if node not in found:
                        found.add(node)
                        stack.extend(self.links[node])
            heads = self.heads[expansion] = [
                (node if isinstance(node, int) else node[1], node) for node in found
                if isinstance(node, int) or node[0] == "head"]
        return heads

    def starts_reaching(self, expansion: bool, head) -> list[int]:
        match = head.match
        text = self.text
        stack = [node for position, node in self._heads(expansion) if match(text, position)]
        reached = set()
        while stack:
            node = stack.pop()
            if node not in reached:
                reached.add(node)
                stack.extend(self.parents.get(node, ()))
        return sorted(start for start, nodes in self.entries[expansion].items() if not reached.isdisjoint(nodes))


_QUOTING_READ_APART = re.compile(r"(?<!<)<<(?!<)|\$'|`|<#|\\['\"]")
_QUOTE_CHAR = re.compile(r"['\"]")
_QUOTED_SPAN = re.compile(r"'[^'\n]*'|\"[^\"\n]*\"")


def _quote_hidden(text: str) -> bytearray:
    hidden = bytearray(len(text))
    if _QUOTING_READ_APART.search(text):
        return hidden
    position = 0
    while (quote := _QUOTE_CHAR.search(text, position)) is not None:
        span = _QUOTED_SPAN.match(text, quote.start())
        if span is None or span.group().startswith('"') and "$(" in span.group():
            return bytearray(len(text))
        hidden[span.start() + 1:span.end() - 1] = b"\x01" * (len(span.group()) - 2)
        position = span.end()
    return hidden


class _Chains:
    def __init__(self, text: str, scan: bool | None = None):
        self.text = text
        self.scan = len(text) > _CHAIN_SCAN_LENGTH if scan is None else scan
        self._graphs: dict[tuple[int, frozenset], _ChainGraph] = {}
        self._starts: dict[int, list[int]] = {}

    def _starts_for(self, rule: _RedirectAware) -> list[int]:
        starts = self._starts.get(id(rule))
        if starts is None:
            key = (rule._flags & re.IGNORECASE, rule.names(self.text))
            graph = self._graphs.get(key)
            if graph is None:
                graph = self._graphs[key] = _ChainGraph(self.text, _chain_pieces(*key))
            starts = self._starts[id(rule)] = graph.starts_reaching(*rule.head())
        return starts

    def search(self, rule: _RedirectAware, position: int = 0):
        if not self.scan:
            return rule.search(self.text, position)
        hidden = rule._hidden(self.text)
        regex = rule._for(self.text)
        starts = self._starts_for(rule)
        for index in range(bisect.bisect_left(starts, position), len(starts)):
            if hidden[starts[index]]:
                continue
            match = regex.match(self.text, starts[index])
            if match:
                return match
        return None

    def finditer(self, rule: _RedirectAware):
        position = 0
        while match := self.search(rule, position):
            yield match
            position = match.end()


_DECLARE = r"(?:declare|typeset)(?P<opts>(?:\s+-[A-Za-z]+)*)"
_FUNCTION_OPTION = re.compile(r"[fF]")
_DUMP_END = r"\s*(?:[\"']\s*)?(?:$|[;&|)>`]|(?<=\s)#)"
_DUMP_NAME_ARG = r"(?:[ \t]+[A-Za-z_]\w*)*"
_DUMP_COMMANDS = _RedirectAware(lambda start, _expansion: (
    start + r"(?:env|printenv|export(?:\s+-p)?|set|\"(?:env|printenv|set)\"|'(?:env|printenv|set)'|"
    + _DECLARE + r"(?P<names>" + _DUMP_NAME_ARG + r"))(?=" + _DUMP_END + r")"),
    re.MULTILINE, re.compile(r"env|export|set|declare|typeset").search)
_SECRET_VAR = r"[A-Za-z_]*(?:SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z_]*"
_SECRET_VAR_REF = re.compile(r"\$\{?" + _SECRET_VAR + r"\b", re.IGNORECASE)
_NAMED_DUMP = _RedirectAware(lambda start, _expansion: (
    start + r"(?:printenv\s+" + _SECRET_VAR + r"\b|(?P<echo>(?:echo|printf)\b))"),
    re.IGNORECASE | re.MULTILINE, re.compile(r"printenv|echo|printf", re.IGNORECASE).search)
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
_TOOL_MARK = "\x00"
_SECRET_ALTERNATIVES = (
    ("aws", _TOOL_MARK + rf"{_O}\s+secretsmanager\s+get-secret-value", True),
    ("aws", r"(?P<ssm>" + _TOOL_MARK + rf"{_O}\s+ssm\s+get-parameters?)\b", True),
    ("aws", _TOOL_MARK + rf"{_O}\s+configure\s+(?:get\s+\S*(?:secret|token|key)|export-credentials)", True),
    ("aws", _TOOL_MARK + rf"{_O}\s+sts\s+(?:get-session-token|get-federation-token|assume-role\S*)", True),
    ("aws", _TOOL_MARK + rf"{_O}\s+ecr\s+get-login-password", True),
    ("op", _TOOL_MARK + rf"{_O}\s+read", False),
    ("op", _TOOL_MARK + rf"(?=[^\n]{{0,{_SEGMENT_SCAN_LIMIT}}}(?:--reveal|--format[= ]json|--fields))"
     + rf"{_O}\s+item\s+get\b", True),
    ("vault", _TOOL_MARK + rf"{_O}\s+kv\s+get", True),
    ("vault", _TOOL_MARK + rf"{_O}\s+read", False),
    ("doppler", r"(?P<doppler>" + _TOOL_MARK + rf"{_O}\s+secrets)\b", False),
    ("kubectl", _TOOL_MARK + rf"(?=[^\n]{{0,{_SEGMENT_SCAN_LIMIT}}}{_KUBECTL_DATA_FORMAT})"
     + _KUBECTL_GET_SECRET, True),
    ("kubectl", r"(?P<configview>" + _TOOL_MARK + rf"{_O}\s+config\s+view)\b", True),
    ("gcloud", _TOOL_MARK + rf"{_O}{_GCLOUD_TRACK}\s+secrets\s+versions\s+access", True),
    ("gcloud", _TOOL_MARK + rf"{_O}{_GCLOUD_TRACK}\s+auth\s+(?:application-default\s+)?"
     + rf"print-(?:access|identity)-token", True),
    ("az", _TOOL_MARK + rf"{_O}\s+keyvault\s+secret\s+show", True),
    ("az", _TOOL_MARK + rf"{_O}\s+account\s+get-access-token", True),
    ("gh", r"(?P<ghstatus>" + _TOOL_MARK + rf"{_O}\s+auth\s+status)\b", True),
    ("gh", _TOOL_MARK + rf"{_O}\s+auth\s+token", True),
    ("heroku", _TOOL_MARK + rf"{_O}\s+config:get", True),
    ("heroku", _TOOL_MARK + rf"{_O}\s+config", False),
    ("infisical", _TOOL_MARK + rf"{_O}\s+secrets", False),
    ("infisical", _TOOL_MARK + rf"{_O}\s+export", False),
    ("bw", _TOOL_MARK + rf"{_O}\s+get", False),
    ("bw", _TOOL_MARK + rf"{_O}\s+list\s+items", True),
)
_SECRET_BODY = "|".join(pattern.replace(_TOOL_MARK, tool) for tool, pattern, _tail in _SECRET_ALTERNATIVES)
_SECRET_TOOL_WORDS = re.compile("|".join(sorted({tool for tool, _pattern, _tail in _SECRET_ALTERNATIVES})),
                                re.IGNORECASE)
_SECRET_COMMANDS = _RedirectAware(lambda start, _expansion: start + r"(?P<cmd>" + _SECRET_BODY + r")\b",
                                  re.IGNORECASE | re.MULTILINE, _SECRET_TOOL_WORDS.search)
_SECRET_IN_PREFIX = re.compile(r"(?P<cmd>(?<![\w-])(?:" + _SECRET_BODY + r"))\b", re.IGNORECASE)
_EXPANSION_WORD = (r"\$\{(?:[^{}]|\{[^{}]*\})*\}|\$\((?:[^()]|\([^()]*\))*\)|\$[A-Za-z_]\w*"
                   r"|\$[0-9@*#?$!]")
_EXPANSION_TOKEN = r"[\"']?(?:" + _EXPANSION_WORD + r")[\"']?"
_EXPANSION_OR_BACKTICK = r"[\"']?(?:" + _EXPANSION_WORD + r"|`[^`\n]+`(?=[^\S\n]|$))[\"']?"
_SECRET_TOOLS = frozenset(tool for tool, _pattern, _tail in _SECRET_ALTERNATIVES)
_ASSIGNED_VALUE = re.compile(r"(?<![\w$])(?P<name>[A-Za-z_]\w*)=(?P<value>[\w.-]+)(?![\w.-])")
_EXPANSION_REFERENCE = re.compile(r"\$(?:\{(?P<braced>[A-Za-z_]\w*)\}|(?P<name>[A-Za-z_]\w*))")
def _resolve_assignments(command: str) -> str:
    values = {match.group("name"): match.group("value") for match in _ASSIGNED_VALUE.finditer(command)
              if match.group("value").lower() in _SECRET_TOOLS}
    if not values:
        return command
    return _EXPANSION_REFERENCE.sub(
        lambda match: values.get(match.group("braced") or match.group("name"), match.group(0)), command)
_EXPANDED_PATH = r"(?:/[\w.-]+)*/|\.{1,2}/"
_GAP_UNIT = r"(?:" + _EXPANDED_PATH + r"|" + _PREFIX_WORD + r"|" + _EXPANSION_TOKEN + r")"
_EXPANDED_GAP = (r"(?:[\w.-]+)?(?:(?=(?P<kf_gap>[^\S\n]*" + _GAP_UNIT + r"(?:[^\S\n]+" + _GAP_UNIT
                 + r"){0,4}))(?P=kf_gap))?")
def _expansion_head(name: str) -> str:
    return (r"(?:" + _EXPANSION_TOKEN + r"[^\S\n]+)*(?=(?P<" + name + r">" + _EXPANSION_OR_BACKTICK + r"))"
            + r"(?P=" + name + r")")


def _expanded_start(expansion_start: str, name: str) -> str:
    return expansion_start + _expansion_head(name) + _EXPANDED_GAP
_SECRET_TAIL = "|".join(
    pattern.replace(_TOOL_MARK, "")
    for _tool, pattern, tail in _SECRET_ALTERNATIVES if tail)
_EXPANDED_COMMANDS = (
    _RedirectAware(lambda _start, expansion: _expanded_start(expansion, "exp") + r"[^\S\n]*(?P<cmd>" + _SECRET_BODY
                   + r")\b", re.IGNORECASE | re.MULTILINE),
    _RedirectAware(lambda _start, expansion: _expanded_start(expansion, "hid") + r"(?P<cmd>" + _SECRET_TAIL + r")\b",
                   re.IGNORECASE | re.MULTILINE),
)
def _expansion_matches(chains: _Chains) -> list:
    if "$" not in chains.text and "`" not in chains.text:
        return []
    found = [match for regex in _EXPANDED_COMMANDS for match in chains.finditer(regex)]
    found.sort(key=lambda match: match.start())
    return found
_READING = _RedirectAware(lambda start, _expansion: start + r"\Z", re.IGNORECASE | re.MULTILINE)
_AWS_VAULT = re.compile(r"aws-vault", re.IGNORECASE)
_WITH_DECRYPTION = re.compile(r"--with-decryption", re.IGNORECASE)
_DOPPLER_DUMP = re.compile(r"\s+(?:download|get)\b", re.IGNORECASE)
_ONLY_NAMES = re.compile(r"--only-names", re.IGNORECASE)
_RAW = re.compile(r"--raw", re.IGNORECASE)
_SHOW_TOKEN = re.compile(r"--show-token", re.IGNORECASE)
_TAIL_OF_HEAD = {"ssm": _WITH_DECRYPTION, "configview": _RAW, "ghstatus": _SHOW_TOKEN}
_LONG_LINE = rf"(?=[^\n]{{{_SEGMENT_SCAN_LIMIT + 1}}})"
_SECRET_TOOL = r"(?:aws|op|vault|doppler|kubectl|gcloud|az|gh|heroku|infisical|bw)"


def _may_be_unchecked(text):
    return bool(_SECRET_TOOL_WORDS.search(text)) or sum(map(text.count, "$({`\\<>")) > _VALUE_ANCHOR_LIMIT


_UNCHECKED_COMMANDS = _RedirectAware(lambda start, _expansion: (
    start + r"(?P<cmd>"
    rf"(?:{_SECRET_TOOL}|kubectl{_O}\s+get|gcloud{_O}\s+(?:alpha|beta))(?=(?:{_OPTION}){{{_OPTION_LIMIT + 1}}})|"
    rf"op{_LONG_LINE}(?={_O}\s+item\s+get\b)|kubectl{_LONG_LINE}(?={_KUBECTL_GET_SECRET})"
    rf"|(?:[A-Za-z_]\w*=|{_REDIRECT_HEAD})(?=(?P<kf_long>{_ANCHORED_VALUE}))(?P=kf_long)(?:{_VALUE_ANCHOR_OR_REDIRECT})"
    r")"), re.IGNORECASE | re.MULTILINE, _may_be_unchecked)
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


_POSIX_CLASS = {
    "alpha": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "digit": "0123456789",
    "alnum": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "lower": "abcdefghijklmnopqrstuvwxyz",
    "space": " \t\n\v\f\r",
    "blank": " \t",
    "xdigit": "0123456789abcdefABCDEF",
    "punct": string.punctuation,
    "cntrl": "".join(chr(code) for code in range(32)) + "\x7f",
    "graph": "".join(chr(code) for code in range(33, 127)),
    "print": "".join(chr(code) for code in range(32, 127)),
    "word": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_",
}

_EVERY_CHAR = frozenset(chr(code) for code in range(32, 127))
_CLASS_MEMBER_LIMIT = 4096
_GLOB_STAR_LIMIT = 8
_GLOB_STAR_TOTAL = 32
_GLOB_NAME_LIMIT = 255
_GLOB_STEP_BUDGET = 150_000
_STAR = object()
_ANY_NAME_CHAR = frozenset(_EVERY_CHAR - {"."})
_CLASS_INNER_CLOSER = {"[:": ":]", "[.": ".]", "[=": "=]"}


def _class_members(body: str) -> set[str] | None:
    members: set[str] = set()

    def one(at: int) -> tuple[str, int]:
        if body[at] == "\\" and at + 1 < len(body):
            return body[at + 1], 2
        if body[at:at + 2] in ("[.", "[="):
            closer = ".]" if body[at + 1] == "." else "=]"
            end = body.find(closer, at + 2)
            if end == -1:
                return "", 1
            if end - at != 3:
                return "", end + 2 - at
            return body[at + 2], end + 2 - at
        return body[at], 1

    index = 0
    while index < len(body):
        if body.startswith("[:", index):
            end = body.find(":]", index)
            name = body[index + 2:end] if end != -1 else ""
            if name in _POSIX_CLASS:
                members |= set(_POSIX_CLASS[name])
                index = end + 2
                continue
        first, first_len = one(index)
        if not first:
            return None
        after = index + first_len
        if after + 1 < len(body) and body[after] == "-":
            last, last_len = one(after + 1)
            if not last:
                return None
            if ord(first) <= ord(last):
                if ord(last) - ord(first) + len(members) > _CLASS_MEMBER_LIMIT:
                    return None
                members.update(chr(code) for code in range(ord(first), ord(last) + 1))
                index = after + 1 + last_len
                continue
        members.add(first)
        index = after
        if len(members) > _CLASS_MEMBER_LIMIT:
            return None
    return members


def _class_at(component: str, index: int) -> tuple[frozenset[str], int] | None:
    start = index + 1
    negated = component[start:start + 1] in ("!", "^")
    start += 1 if negated else 0
    end = start + 1 if component[start:start + 1] == "]" else start
    while end < len(component) and component[end] != "]":
        if component[end] == "\\":
            end += 2
            continue
        close = -1
        closer = _CLASS_INNER_CLOSER.get(component[end:end + 2])
        if closer:
            close = component.find(closer, end + 2)
        end = close + 2 if close != -1 else end + 1
    if end >= len(component):
        return None
    members = _class_members(component[start:end])
    if members is None:
        return frozenset(), end
    if not members:
        return None
    return frozenset(_EVERY_CHAR - members if negated else members), end


@lru_cache(maxsize=4096)
def _glob_atoms(component: str) -> tuple:
    atoms: list = []
    index = 0
    while index < len(component):
        ch = component[index]
        if ch == "*":
            atoms.append(_STAR)
            index += 1
            continue
        if ch == "?":
            atoms.append(_ANY_NAME_CHAR)
            index += 1
            continue
        if ch == "[":
            found = _class_at(component, index)
            if found:
                atoms.append(frozenset(char.lower() for char in found[0]))
                index = found[1] + 1
                continue
            atoms.extend(frozenset(ch.lower()) for ch in component[index:])
            break
        atoms.append(frozenset(ch.lower()))
        index += 1
    return tuple(atoms)


def _name_atoms(pattern: str) -> list:
    return [_STAR if ch == "*" else ch for ch in pattern.casefold()]


@lru_cache(maxsize=8192)
def _meets(component: str, pattern: str) -> tuple[bool, int]:
    glob = _glob_atoms(component)
    if _STAR not in glob:
        return _meet_without_stars(glob, pattern), len(glob) // 16 + 1
    return _can_meet(glob, _name_atoms(pattern))


def _can_meet(glob: tuple, name: list) -> tuple[bool, int]:
    seen: dict[tuple[int, int], bool] = {}
    steps = [0]

    def walk(i: int, j: int) -> bool:
        steps[0] += 1
        if i == len(glob) and j == len(name):
            return True
        if (i, j) in seen:
            return seen[(i, j)]
        seen[(i, j)] = False
        if i < len(glob) and glob[i] is _STAR:
            found = any(walk(i + 1, j + span) for span in range(_GLOB_STAR_LIMIT + 1)
                        if j + span <= len(name) and "." not in name[j:j + span])
        elif j < len(name) and name[j] is _STAR:
            least = 1 if j == len(name) - 1 and name[j - 1:j] == ["."] else 0
            found = any(walk(i + span, j + 1) for span in range(least, len(glob) - i + 1))
        elif i < len(glob) and j < len(name) and (not glob[i] or glob[i] & {name[j]}):
            found = walk(i + 1, j + 1)
        else:
            found = False
        seen[(i, j)] = found
        return found

    return walk(0, 0), steps[0]


class _Budget:
    def __init__(self) -> None:
        self.steps = 0
        self.decided: dict[str, bool] = {}

    def charge(self, steps: int) -> None:
        self.steps += steps
        if self.steps > _GLOB_STEP_BUDGET:
            raise _GlobBudgetSpent

    def meets(self, component: str, pattern: str) -> bool:
        found, steps = _meets(component, pattern)
        self.charge(steps)
        return found


_ANY_MARK = "\x00"
_EVERY_MARK = "\x01"


def _name_regex_piece(pattern: str) -> str:
    folded = pattern.casefold()
    parts = []
    for at, char in enumerate(folded):
        if char == "*":
            parts.append(".+" if at == len(folded) - 1 and folded[at - 1:at] == "." else ".*")
        elif char == ".":
            parts.append("[." + _EVERY_MARK + "]")
        else:
            parts.append("[" + re.escape(char) + _ANY_MARK + _EVERY_MARK + "]")
    return "".join(parts)


_SENSITIVE_REGEX = re.compile("|".join(_name_regex_piece(name) for name in SENSITIVE_NAMES), re.S)
_ORDINARY_REGEX = re.compile("|".join(_name_regex_piece(name) for name in ORDINARY_NAMES), re.S)


def _without_stars(atoms: tuple) -> str | None:
    marks = []
    for atom in atoms:
        if atom is _STAR:
            return None
        if atom is _ANY_NAME_CHAR:
            marks.append(_ANY_MARK)
        elif not atom:
            marks.append(_EVERY_MARK)
        elif len(atom) == 1 and not atom & {_ANY_MARK, _EVERY_MARK}:
            marks.extend(atom)
        else:
            return None
    return "".join(marks)


@lru_cache(maxsize=256)
def _name_pieces(pattern: str) -> tuple[str, ...]:
    return tuple(pattern.casefold().split("*"))


def _meet_without_stars(glob: list, pattern: str) -> bool:
    def fits(at: int, piece: str) -> bool:
        return all(not glob[at + k] or char in glob[at + k] for k, char in enumerate(piece))

    pieces = _name_pieces(pattern)
    if len(pieces) == 1:
        return len(glob) == len(pattern) and fits(0, pieces[0])
    first, middle, last = pieces[0], pieces[1:-1], pieces[-1]
    end = len(glob) - len(last) - (1 if pattern.endswith(".*") else 0)
    if end < len(first) or not fits(0, first) or not fits(len(glob) - len(last), last):
        return False
    at = len(first)
    for piece in middle:
        at = next((start for start in range(at, end - len(piece) + 1) if fits(start, piece)), -1)
        if at == -1:
            return False
        at += len(piece)
    return True


def _glob_names_a_name(component: str, budget: _Budget) -> bool:
    if all(ch == "*" for ch in component):
        return False
    if component.count("*") > _GLOB_STAR_TOTAL:
        return True
    if len([atom for atom in _glob_atoms(component) if atom is not _STAR]) > _GLOB_NAME_LIMIT:
        return False
    if component in budget.decided:
        return budget.decided[component]
    marked = _without_stars(_glob_atoms(component))
    if marked is not None:
        budget.charge(len(marked) // 16 + 1)
        named = bool(_SENSITIVE_REGEX.fullmatch(marked)) and not _ORDINARY_REGEX.fullmatch(marked)
        budget.decided[component] = named
        return named
    extension = component.startswith("*.")
    suffix = component.endswith(".*")
    named = (any(budget.meets(component, name) for name in SENSITIVE_NAMES
                 if (not extension or name.startswith("*")) and not (suffix and name.startswith("*")))
             and not any(budget.meets(component, name) for name in ORDINARY_NAMES))
    budget.decided[component] = named
    return named


def _glob_names_sensitive(word: str, budget: _Budget) -> bool:
    return any(any(ch in c for ch in "*?[") and _glob_names_a_name(c, budget) for c in word.split("/"))


class _GlobBudgetSpent(Exception):
    pass


_GLOB_BUDGET_REFUSAL = (
    "keyfence blocked this command: it holds so many wildcards that deciding whether one "
    "names a secret file would take too long to be a guard. Name the files, or use fewer wildcards.")
_SHELL_TOKEN = re.compile(
    r"(?P<comment>(?<![^\s;&|()`])#[^\n`]*)"
    r"|(?P<redirect>\d*[<>]+&?)"
    r"|(?P<word>(?:\\.|\$'(?:\\.|[^'\\])*'|'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;&|()`<>'\"\\])+)"
    r"|(?P<cut>[;&|()`\n])|[^\S\n]+|.", re.S)
_QUOTE_PIECE = re.compile(r"\$'((?:\\.|[^'\\])*)'|'([^']*)'|\"((?:\\.|[^\"\\])*)\"|\\(.)", re.S)
_DOUBLE_QUOTE_ESCAPE = re.compile(r"\\([\\\"$`\n])")
_ANSI_C_LETTERS = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
    "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?",
}
_HEX_DIGITS = "0123456789abcdefABCDEF"
_ALL_QUOTED = re.compile(r"(?:\$'(?:\\.|[^'\\])*'|'[^']*'|\"(?:\\.|[^\"\\])*\")+", re.S)
_SINGLE_QUOTED_WORD = re.compile(r"'[^']*'")
_WORD_PARTS = re.compile(r"[=,:]+")
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_SEARCH_DEPTH = 3
_SCRIPT_HEADS = frozenset(("sh", "bash", "zsh", "dash", "ksh"))
_STDIN_SHELLS = _SCRIPT_HEADS | frozenset(("ash", "mksh", "csh", "tcsh", "fish", "pwsh", "eval", "source", ".",
                                           "ssh", "su", "sudo", "doas", "parallel", "script"))
_NAME_READERS = frozenset(("cat", "head", "tail", "less", "more"))
_SHELL_OUT = re.compile(r"`|\$\(|\$\{[\s|]|\b(?:system|exec\w*|spawn\w*|popen\w*|subprocess|child_process|shell_exec"
                        r"|passthru|proc_open|Open3|qx|getoutput|getstatusoutput|check_output|iex|Invoke-Expression"
                        r"|Start-Process)\b|do\s+shell\s+script|%x|\|\s*[\"')]"
                        r"|[\"'(]\s*\|", re.I)
_WRAPPER_WORDS = frozenset(("sudo", "doas", "env", "command", "builtin", "eval", "exec",
                            "time", "nice", "nohup", "xargs", "timeout", "stdbuf", "aws-vault"))
_SED_E_ADDRESS = "0123456789$!,~+-"
_SED_ADDRESS_FLAGS = "IM"
_SED_GAP = " \t{"
_TEXT_COMMANDS = frozenset(("echo", "printf", "sed", "awk", "gawk", "mawk", "nawk"))
_HOLDING_HEADS = _TEXT_COMMANDS | frozenset(("cd", "true", "false", ":", "sudo", "nice", "nohup", "time"))
_LITERAL_QUOTED = re.compile(r"(?:'[^']*'|\"[^\"\\$`]*\")+")
_SED_ADDRESS = r"(?:\d+|\$|/(?:\\.|[^/\\\n])*/I?)"
_PLAIN_SED = re.compile(
    r"(?:[ \t\n]*(?:" + _SED_ADDRESS + r"(?:(?=[ \t]*,)[ \t]*,[ \t]*" + _SED_ADDRESS + r")?[ \t]*)?(?:![ \t]*)?"
    r"(?:[dpP=]|s(?P<d>[^\s\\])(?:\\.|(?!(?P=d))[^\\\n])*(?P=d)(?:\\.|(?!(?P=d))[^\\\n])*(?P=d)[gpiImM0-9]*)"
    r"[ \t]*(?:[;\n]|\Z))+")
_AWK_RUNS = re.compile(r"system|\||@")
_AWK_STRING = re.compile(r"\"((?:\\[\s\S]|[^\"\\])*)(?:\"|\\?\Z)")


def _option_table(pattern: str, file: str, value: str) -> dict[str, str]:
    table = dict.fromkeys(value.split(), "value")
    table.update(dict.fromkeys(file.split(), "file"))
    table.update(dict.fromkeys(pattern.split(), "pattern"))
    return table


_GREP_OPTIONS = _option_table(
    "-e --regexp", "-f --file",
    "-A -B -C -m -d -D --include --exclude --exclude-dir --exclude-from --after-context "
    "--before-context --context --max-count --directories --devices --label --binary-files")
_SEARCH_OPTIONS = {
    "grep": _GREP_OPTIONS, "egrep": _GREP_OPTIONS, "fgrep": _GREP_OPTIONS,
    "git": _option_table("-e", "-f", "-A -B -C -m --max-depth --threads --after-context "
                                     "--before-context --context --max-count"),
    "rg": _option_table(
        "-e --regexp", "-f --file",
        "-A -B -C -m -g -t -T -j -M -d -E -r --glob --iglob --type --type-not --type-add "
        "--type-clear --threads --max-columns --max-depth --maxdepth --max-filesize --encoding "
        "--replace --pre --pre-glob --sort --sortr --colors --color --context-separator "
        "--field-match-separator --field-context-separator --path-separator --ignore-file "
        "--engine --after-context --before-context --context --max-count --dfa-size-limit "
        "--regex-size-limit --hyperlink-format"),
    "ag": _option_table("", "", "-G -g -p -m --file-search-regex --ignore --ignore-dir --depth "
                                "--pager --path-to-ignore --max-count --workers"),
    "ack": _option_table("--match", "", "-A -B -C -m --ignore-dir --ignore-file --type-add "
                                        "--type-set --output --max-count"),
}


def _decode_ansi_c(body: str) -> str:
    out: list[str] = []
    index = 0
    length = len(body)
    while index < length:
        if body[index] != "\\" or index + 1 == length:
            out.append(body[index])
            index += 1
            continue
        char = body[index + 1]
        if char in _ANSI_C_LETTERS:
            out.append(_ANSI_C_LETTERS[char])
            index += 2
            continue
        if char in "01234567":
            end = index + 2
            while end < length and end < index + 4 and body[end] in "01234567":
                end += 1
            out.append(chr(int(body[index + 1:end], 8) & 0xFF))
            index = end
            continue
        if char in "xXuU":
            width = 2 if char in "xX" else 4 if char == "u" else 8
            end = index + 2
            limit = min(length, index + 2 + width)
            while end < limit and body[end] in _HEX_DIGITS:
                end += 1
            if end == index + 2:
                out.append("\\" + char)
                index += 2
                continue
            code = int(body[index + 2:end], 16)
            out.append(chr(code) if code <= 0x10FFFF else body[index:end])
            index = end
            continue
        if char == "c" and index + 2 < length:
            out.append(chr(ord(body[index + 2]) & 0x1F))
            index += 3
            continue
        out.append("\\")
        index += 1
    return "".join(out).split("\0", 1)[0]


def _unquote(raw: str) -> str:
    def piece(match: re.Match) -> str:
        if match.group(1) is not None:
            return _decode_ansi_c(match.group(1))
        if match.group(2) is not None:
            return match.group(2)
        if match.group(3) is not None:
            return _DOUBLE_QUOTE_ESCAPE.sub(r"\1", match.group(3))
        return match.group(4)
    return _QUOTE_PIECE.sub(piece, raw)


class _SearchArgs:
    def __init__(self, command: str):
        self.options = _SEARCH_OPTIONS[command]
        self.abbreviations = command != "rg"
        self.pattern_seen = False
        self.options_done = False
        self.next_value = ""

    def word_to_check(self, raw: str, text: str) -> str | None:
        if self.next_value:
            kind, self.next_value = self.next_value, ""
            return None if kind == "pattern" else text
        if not self.options_done and text.startswith("-") and text != "-":
            return self._option(text)
        if self.pattern_seen:
            return text
        self.pattern_seen = True
        return None if not text or _ALL_QUOTED.fullmatch(raw) else text

    def _option(self, text: str) -> str | None:
        if text == "--":
            self.options_done = self.pattern_seen = True
            return None
        if text.startswith("--"):
            name, equals, value = text.partition("=")
            kind = self.options.get(name) or self._abbreviated(name)
            if not kind:
                return value or None
            return self._take(kind, value, equals)
        for at, letter in enumerate(text[1:], 2):
            kind = self.options.get("-" + letter)
            if kind:
                return self._take(kind, text[at:], text[at:])
        return None

    def _abbreviated(self, name: str) -> str | None:
        if not self.abbreviations:
            return None
        kinds = {kind for option, kind in self.options.items() if option.startswith(name) and option.startswith("--")}
        return kinds.pop() if len(kinds) == 1 else None

    def _take(self, kind: str | None, value: str, attached: str) -> str | None:
        if not kind:
            return None
        if kind != "value":
            self.pattern_seen = True
        if not attached:
            self.next_value = kind
            return None
        return None if kind == "pattern" else value


class _Held:
    def __init__(self):
        self.words: list[str] = []
        self.unsafe = False


class _TextArgs:
    def __init__(self, command: str, held: _Held):
        self.command = "awk" if command.endswith("awk") else command
        self.held = held
        self.options_done = self.plain_args = command in ("echo", "printf")
        self.script_seen = False
        self.next_kind = ""

    def holds(self, raw: str, text: str) -> bool:
        literal = bool(_LITERAL_QUOTED.fullmatch(raw))
        if self.command == "printf" and text.startswith("-v"):
            self.held.unsafe = True
        if self.command in ("echo", "printf"):
            return literal
        if self.next_kind:
            kind, self.next_kind = self.next_kind, ""
            return kind == "script" and self._script(text, literal)
        if not self.options_done and text.startswith("-") and text != "-":
            self._option(text)
            return False
        if self.script_seen:
            return False
        self.script_seen = True
        return self._script(text, literal)

    def _script(self, text: str, literal: bool) -> bool:
        if self.command == "sed":
            plain = not text or bool(_PLAIN_SED.fullmatch(text))
        else:
            plain = not _AWK_RUNS.search(text)
        if not plain:
            self.held.unsafe = True
        return plain and literal and bool(text)

    def _option(self, text: str) -> None:
        if text == "--":
            self.options_done = True
            return
        if self.command == "sed":
            self._sed_option(text)
        else:
            self._awk_option(text)

    def _sed_option(self, text: str) -> None:
        name, equals, _ = text.partition("=")
        if text.startswith("--"):
            if name.startswith("--e"):
                self._expect_script(equals)
            elif name.startswith("--f"):
                self.held.unsafe = True
            elif name.startswith("--l") and not equals:
                self.next_kind = "value"
            return
        letters = text[1:]
        for at, letter in enumerate(letters, 1):
            if letter == "f":
                self.held.unsafe = True
                return
            if letter == "e":
                self._expect_script(at < len(letters))
                return
            if letter in "il":
                if letter == "l" and at == len(letters):
                    self.next_kind = "value"
                return

    def _expect_script(self, attached: bool | str) -> None:
        self.script_seen = True
        if attached:
            self.held.unsafe = True
        else:
            self.next_kind = "script"

    def _awk_option(self, text: str) -> None:
        name, equals, _ = text.partition("=")
        if text.startswith("--"):
            if any(option.startswith(name) for option in ("--file", "--source", "--include", "--exec", "--load", "--debug")):
                self.held.unsafe = True
            elif any(option.startswith(name) for option in ("--assign", "--field-separator")) and not equals:
                self.next_kind = "value"
            return
        letters = text[1:]
        for at, letter in enumerate(letters, 1):
            if letter in "feEilWD":
                self.held.unsafe = True
                return
            if letter in "vFdop":
                if letter in "vF" and at == len(letters):
                    self.next_kind = "value"
                return


def _single_quoted_out(match: re.Match) -> str:
    return "" if match.group(2) is not None else match.group(0)


def _check_word(text: str, bare_names: bool, found: list[str], budget: _Budget) -> None:
    for part in _WORD_PARTS.split(text):
        if not word_is_candidate(part, bare_names):
            continue
        word = part
        for opener, closer, mark_open, mark_close in (("[:", ":]", "\x01", "\x02"),
                                                     ("[=", "=]", "\x03", "\x04")):
            word = word.replace(mark_open, opener).replace(mark_close, closer)
        if _glob_names_sensitive(word, budget):
            found.append(word)


def _scan_heredoc_bodies(masked: str, position: int, heredocs: list[tuple[str, bool, bool]], bare_names: bool,
                         found: list[str], budget: _Budget, held: _Held, quoted_bodies: list[str]) -> int:
    pending = heredocs[:]
    heredocs.clear()
    for delimiter, tabs, quoted in pending:
        start = position
        while position < len(masked):
            end = masked.find("\n", position)
            end = len(masked) if end == -1 else end
            line = masked[position:end]
            position = end + 1
            if (line.lstrip("\t") if tabs else line) == delimiter:
                break
        if quoted:
            quoted_bodies.append(masked[start:position])
        else:
            _scan_heredoc_body(masked[start:position], bare_names, found, budget, held)
    return min(position, len(masked))


def _scan_heredoc_body(body: str, bare_names: bool, found: list[str], budget: _Budget, held: _Held) -> None:
    _scan_for_globs(body, bare_names, found, budget, _SEARCH_DEPTH, held)
    if any(quote in body for quote in "'\"\\{}"):
        for quote in "'\"\\{}":
            body = body.replace(quote, " ")
        _scan_for_globs(body, bare_names, found, budget, _SEARCH_DEPTH, held)


def globs_naming_sensitive(command: str, bare_names: bool = False) -> list[str]:
    masked = _mask_url_spans(command)
    for opener, closer, mark_open, mark_close in (("[:", ":]", "\x01", "\x02"),
                                                 ("[=", "=]", "\x03", "\x04")):
        masked = masked.replace(opener, mark_open).replace(closer, mark_close)
    found: list[str] = []
    held = _Held()
    budget = _Budget()
    _scan_for_globs(masked, bare_names, found, budget, 0, held)
    if held.unsafe:
        for text in held.words:
            _check_word(text, bare_names, found, budget)
    return found


def _rescan_script(script: list[str] | None, bare_names: bool, found: list[str], budget: _Budget,
                   depth: int, held: _Held) -> None:
    if script and depth < _SEARCH_DEPTH:
        _scan_for_globs(" ".join(script), bare_names, found, budget, depth + 1, held)


def _sed_e_texts(script: str) -> list[str]:
    texts = []
    for line in script.split("\n"):
        at = 0
        while at < len(line):
            while at < len(line) and line[at] in _SED_GAP:
                at += 1
            if at >= len(line):
                break
            char = line[at]
            if char in _SED_E_ADDRESS:
                at += 1
                continue
            if char in "/\\":
                delimiter = line[at + 1:at + 2] if char == "\\" else char
                if not delimiter:
                    break
                end = at + (2 if char == "\\" else 1)
                while end < len(line) and line[end] != delimiter:
                    end += 2 if line[end] == "\\" else 1
                if end >= len(line):
                    break
                at = end + 1
                while at < len(line) and line[at] in _SED_ADDRESS_FLAGS:
                    at += 1
                continue
            if char == "e":
                text = line[at + 1:].strip()
                if text:
                    texts.append(text)
                break
            end = line.find(";", at)
            if end == -1:
                break
            at = end + 1
    return texts


def _scan_for_globs(masked: str, bare_names: bool, found: list[str], budget: _Budget, depth: int,
                    held: _Held) -> None:
    at_start = True
    wrapped_by_path = False
    git_next = False
    redirect = ""
    search: _SearchArgs | None = None
    text_args: _TextArgs | None = None
    heredocs: list[tuple[str, bool, bool]] = []
    script: list[str] | None = None
    shell_state = ""
    sed_script = False
    head = ""
    shell_may_read = False
    quoted_bodies: list[str] = []
    position = 0
    while position < len(masked):
        token = _SHELL_TOKEN.match(masked, position)
        position = token.end()
        kind = token.lastgroup
        if kind == "cut":
            if token.group() == "`":
                held.unsafe = True
            _rescan_script(script, bare_names, found, budget, depth, held)
            at_start, wrapped_by_path, git_next, redirect, search, text_args = True, False, False, "", None, None
            script, shell_state, sed_script, head = None, "", False, ""
            if token.group() == "\n" and heredocs:
                position = _scan_heredoc_bodies(masked, position, heredocs, bare_names, found, budget, held,
                                                quoted_bodies)
            continue
        if kind == "redirect":
            redirect = token.group().lstrip("0123456789")
            continue
        if kind != "word":
            continue
        raw = token.group()
        text = _unquote(raw)
        quoted_literal = head in _NAME_READERS and not at_start and bool(_SINGLE_QUOTED_WORD.fullmatch(raw))
        shell_may_read = shell_may_read or "$" in text or text.lower().rpartition("/")[2] in _STDIN_SHELLS
        if "$" in raw and "$" in _QUOTE_PIECE.sub(_single_quoted_out, raw):
            held.unsafe = True
        if depth < _SEARCH_DEPTH and '"' in raw and ("$(" in raw or "`" in raw):
            _scan_for_globs(raw.replace('"', " "), bare_names, found, budget, depth + 1, held)
        if script is not None:
            script.append(text)
        if redirect:
            if redirect == "<<" and depth < _SEARCH_DEPTH:
                delimiter = text
                heredocs.append((delimiter.lstrip("-"), delimiter.startswith("-"),
                                 any(char in raw for char in "'\"\\")))
            redirect = ""
        elif bare_names:
            pass
        elif shell_state:
            at_start = False
            if text.startswith("-") or text.startswith("+"):
                if "c" in text[1:] and not text.startswith("--"):
                    shell_state = "command"
                elif shell_state == "shell":
                    shell_state = "option"
            elif shell_state == "command":
                _rescan_script([text], bare_names, found, budget, depth, held)
                shell_state = ""
            elif shell_state == "shell":
                shell_state = ""
        elif text_args:
            if (raw[0] in "'\"-" or not text_args.plain_args) and text_args.holds(raw, text):
                held.words.append(text)
                continue
            if text_args.command == "awk" and depth < _SEARCH_DEPTH and _AWK_RUNS.search(text):
                for literal in _AWK_STRING.findall(text):
                    _scan_for_globs(literal, bare_names, found, budget, depth + 1, held)
        elif search:
            checked = search.word_to_check(raw, text)
            if checked is None:
                continue
            text = checked
        elif git_next:
            git_next = False
            if text.lower() == "grep":
                search = _SearchArgs("git")
                continue
        elif at_start:
            low = text.lower()
            if text != "$" and not _ASSIGNMENT.match(text) and low not in _HOLDING_HEADS:
                held.unsafe = True
            if low == "git" and not wrapped_by_path:
                git_next, at_start = True, False
                continue
            if _ASSIGNMENT.match(text):
                _check_glob_word(text[_ASSIGNMENT.match(text).end():], bare_names, found, budget, depth, held)
                continue
            if text == "$":
                continue
            if low in _SEARCH_OPTIONS and low != "git" and not wrapped_by_path:
                search = _SearchArgs(low)
                continue
            name = low.rpartition("/")[2]
            if not text.startswith("-"):
                head = name
            if low in _TEXT_COMMANDS:
                at_start = False
                text_args = _TextArgs(low, held)
                sed_script = low == "sed"
                continue
            at_start = name in _WRAPPER_WORDS
            wrapped_by_path = at_start and "/" in text
            if low == "eval":
                script = []
            elif name in _SCRIPT_HEADS:
                shell_state = "shell"
            sed_script = name == "sed"
        for part in _WORD_PARTS.split(text):
            if depth < _SEARCH_DEPTH and len(part) > 2 and part.startswith("-") and not part.startswith("--"):
                _scan_for_globs(part[2:], bare_names, found, budget, depth + 1, held)
            if sed_script and depth < _SEARCH_DEPTH:
                unsafe = held.unsafe
                for line in _sed_e_texts(part):
                    _scan_for_globs(line, bare_names, found, budget, depth + 1, held)
                held.unsafe = unsafe
            if not word_is_candidate(part, bare_names) or quoted_literal:
                continue
            word = part
            for opener, closer, mark_open, mark_close in (("[:", ":]", "\x01", "\x02"),
                                                         ("[=", "=]", "\x03", "\x04")):
                word = word.replace(mark_open, opener).replace(mark_close, closer)
            if _glob_names_sensitive(word, budget):
                found.append(word)
    _rescan_script(script, bare_names, found, budget, depth, held)
    for body in quoted_bodies:
        if shell_may_read or _SHELL_OUT.search(body):
            _scan_heredoc_body(body, bare_names, found, budget, held)


def _check_glob_word(text: str, bare_names: bool, found: list[str], budget: _Budget, depth: int,
                     held: _Held) -> None:
    for part in _WORD_PARTS.split(text):
        if depth < _SEARCH_DEPTH and len(part) > 2 and part.startswith("-") and not part.startswith("--"):
            _scan_for_globs(part[2:], bare_names, found, budget, depth + 1, held)
        if not word_is_candidate(part, bare_names):
            continue
        word = part
        for opener, closer, mark_open, mark_close in (("[:", ":]", "\x01", "\x02"),
                                                     ("[=", "=]", "\x03", "\x04")):
            word = word.replace(mark_open, opener).replace(mark_close, closer)
        if _glob_names_sensitive(word, budget):
            found.append(word)


def word_is_candidate(word: str, bare_names: bool) -> bool:
    if word.startswith("-"):
        return False
    if not bare_names and not any(c in word for c in "/._"):
        return False
    return not _is_url_remainder(word) and any(c in word for c in "*?[")


def _record_literal_path(word: str, found: list[str]) -> None:
    if not word or word.startswith("-") or not any(c in word for c in "/._"):
        return
    found.append(word)
    if any(glob in word for glob in "*?[") and not _is_url_remainder(word):
        unglobbed = _GLOB.sub("", word)
        if unglobbed and unglobbed != word:
            found.append(unglobbed)
        if _bracket_class_spans(word) and _may_name_sensitive(word):
            found.extend(_expand_bracket_classes(word))


def paths_in_command(command: str) -> list[str]:
    found: list[str] = []
    masked = _mask_url_spans(command)
    for word in _WORD_SEPARATORS.split(masked):
        _record_literal_path(word, found)
    if not any(c in masked for c in "'\"\\"):
        return found
    position = 0
    while position < len(masked):
        token = _SHELL_TOKEN.match(masked, position)
        position = token.end()
        if token.lastgroup != "word":
            continue
        raw = token.group()
        if not any(c in raw for c in "'\"\\"):
            continue
        for part in _WORD_PARTS.split(_unquote(raw)):
            _record_literal_path(part, found)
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
_ENV_RUN = r"[^\s;&|()<>`\"'\\]*(?:\\(?:[^\s;&|()<>`]|(?![^\s;&|()<>`]))[^\s;&|()<>`\"'\\]*)*"
_ENV_WORD = (
    r"\s+(?:" + _ENV_VALUE_OPTION + r"(?:\s+" + _ARG_CHAR + r"+|(?!\s+" + _ARG_CHAR + r"))"
    r"|(?!" + _ENV_VALUE_OPTION + r")-" + _ARG_CHAR + r"*"
    r"|[A-Za-z_]\w*=" + _ENV_RUN + r"(?:(?:\"(?:[^\"\\]|\\[\s\S])*\"|'[^']*')" + _ENV_RUN + r")*)")
_PRINTENV_WORD = r"\s+-" + _ARG_CHAR + r"*"


def _nothing_but(word: str) -> str:
    return (f"(?:(?:{word}){{1,{_DUMP_WORD_LIMIT}}}{_DUMP_END}"
            f"|(?:{word}){{{_DUMP_WORD_LIMIT + 1}}})")


_OPTION_DUMPS = _RedirectAware(lambda start, _expansion: (
    start + r"[\"']?(?:env[\"']?" + _nothing_but(_ENV_WORD)
    + r"|printenv[\"']?" + _nothing_but(_PRINTENV_WORD) + r")"), re.MULTILINE)
_SEGMENT_END = re.compile(r"[;|\n]|" + _AMPERSAND_SEPARATOR)
_SUBSTITUTION_END = re.compile(r"[)`]")
_ANCHOR = re.compile(r"[;&|(`{\n]|\b(?:then|do|else)\b", re.IGNORECASE)
_GH_AUTH_STATUS = _RedirectAware(lambda _start, expansion: (
    expansion + r"(?:" + _expansion_head("ghexp") + _EXPANDED_GAP + r"[^\S\n]*(?:gh[^\S\n]+)?[^\S\n]*"
    + r"|gh[^\S\n]+)" + r"auth\s+status\b"), re.IGNORECASE)
_OP_FORMAT_JSON = re.compile(r"(?<![\w])OP_FORMAT=(?:[\"'])?json(?:[\"'])?(?!\w)", re.IGNORECASE)
_OP_ITEM_GET = re.compile(r"(?<!\w)op" + _O + r"\s+item\s+get\b", re.IGNORECASE)
_SHORT_OPTION_WITH_T = re.compile(r"[\s\"']-[a-su-z]*t", re.IGNORECASE)


def _shows_the_gh_token(segments: list[str]) -> bool:
    for segment in segments:
        if _SHORT_OPTION_WITH_T.search(segment):
            status = _Chains(segment).search(_GH_AUTH_STATUS)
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


def _prints_a_named_variable(command: str, ends: list[int], chains: _Chains) -> bool:
    length = len(command)
    refs = [m.start() for m in _SECRET_VAR_REF.finditer(command)]
    for match in chains.finditer(_NAMED_DUMP):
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


def _secret_command(command: str, lines: list[int], ends: list[int], chains: _Chains):
    length = len(command)
    tails = {name: [m.start() for m in tail.finditer(command)] for name, tail in _TAIL_OF_HEAD.items()}
    only_names = [m.start() for m in _ONLY_NAMES.finditer(command)]
    comment_state: tuple[list[int], set[int]] | None = None

    def prints(match) -> bool:
        nonlocal comment_state
        end = match.end()
        groups = match.groupdict()
        head = next((name for name in _TAIL_OF_HEAD if groups.get(name) is not None), None)
        if head is not None:
            return _found_after(tails[head], end, _line_end(lines, end, length))
        if groups.get("doppler") is not None:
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
    extra = _expansion_matches(chains)
    position = 0
    at = 0
    while True:
        match = chains.search(_SECRET_COMMANDS, position)
        while at < len(extra) and (match is None or extra[at].start() < match.start()):
            match = extra[at]
            at += 1
        if match is None:
            break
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
    chains = _Chains(command)
    dump = [m for m in chains.finditer(_DUMP_COMMANDS)
            if not _FUNCTION_OPTION.search(m.group("opts") or "")
            and (not m.group("names") or not m.group("opts") or "p" in m.group("opts"))]
    ends = [m.end() for m in _SEGMENT_END.finditer(command)]
    if (dump or _PROC_ENVIRON.search(command) or _prints_a_named_variable(command, ends, chains)
            or ("env" in command and chains.search(_OPTION_DUMPS))):
        return "it prints environment variables that hold the secrets keyfence protects"
    if _shows_the_gh_token(_SEGMENT_END.split(command)):
        return "`gh auth status -t` prints secret values"
    if _op_item_get_as_json(command):
        return "`OP_FORMAT=json op item get` prints secret values"
    m = _secret_command(command, [m.start() for m in _NEWLINE.finditer(command)], ends, chains)
    if m:
        if m.groupdict().get("exp"):
            return (f"behind the expansion `{m.group('exp')}` is `{m.group('cmd')}`, which prints "
                    "secret values")
        if m.groupdict().get("hid"):
            return (f"its first word is the expansion `{m.group('hid')}`, so keyfence cannot tell "
                    "which command runs, and the words after it read like a command that prints "
                    "secret values")
        return f"`{m.group('cmd')}` prints secret values"
    if "$" in command:
        resolved = _resolve_assignments(command)
        if resolved != command:
            m = _secret_command(resolved, [m.start() for m in _NEWLINE.finditer(resolved)],
                                [m.end() for m in _SEGMENT_END.finditer(resolved)], _Chains(resolved))
            if m:
                return f"`{m.group('cmd')}` prints secret values, and an expansion in it is set to that"
    m = chains.search(_UNCHECKED_COMMANDS)
    if m and m.group("kf_long") is not None:
        return (f"a `NAME=value` word or a redirect target in it holds more than {_VALUE_ANCHOR_LIMIT} of "
                "`{`, `${ }`, `( )`, a backtick, a redirect, a `$` keyfence cannot read or an escaped "
                "`;&|()<>`, so keyfence cannot tell which command it is a prefix of")
    if m:
        return (f"this `{m.group('cmd')}` command has more options or characters than keyfence reads "
                f"({_OPTION_LIMIT} options, {_SEGMENT_SCAN_LIMIT} characters), so it cannot tell whether "
                "the command prints secret values")
    return None


_CONTINUATION = {joiner: re.compile(re.escape(joiner) + r"\r?\n")
                 for joiners in _JOINERS.values() for joiner in joiners}
_SINGLE_QUOTED = re.compile(r"('[^']*')", re.S)
_COMMAND_START_CHARS = ("", " ", "\t", "\n", ";", "&", "|", "(")
_HEREDOC_START = re.compile(r"<<(?!<)(-?)[ \t]*((?:\\.|'[^'\n]*'|\"[^\"\n]*\"|[^ \t\n;&|()<>`'\"\\])+)")
_CASE_WORD = re.compile(r"(case|esac)(?=[\s;&|)])")
_PLAIN_TEXT = {
    "`": re.compile(r"[^`\\\n]+"),
    '"': re.compile(r"[^\"\\\n$`]+"),
    "{": re.compile(r"[^}\\\n'\"$`]+"),
    0: re.compile(r"(?:(?!(?:case|esac)[\s;&|)])[^\\\n`\"'$#()<])+"),
}


def _joined_lines(command: str, per_line: bool, joiner: str, unquoted_heredocs: bool = True) -> str:
    pieces = []
    start = index = 0
    length = len(command)
    stack: list = [0]
    cases = [0]
    heredocs: list[tuple[str, bool, bool]] = []
    closes: dict[str, dict[int, int]] = {}
    word_goes_on = -1
    while index < length:
        context = stack[-1]
        plain = _PLAIN_TEXT[context if isinstance(context, str) else 0].match(command, index)
        if plain:
            index = plain.end()
            continue
        char = command[index]
        before = command[index - 1:index]
        if char == joiner:
            if command.startswith("\n", index + 1):
                pieces.append(command[start:index])
                start = index + 2
            index += 2
            continue
        if char == "\n" and heredocs:
            pieces.append(command[start:index + 1])
            index = start = _joined_heredoc_bodies(command, index + 1, heredocs, joiner, pieces)
            heredocs.clear()
            if per_line:
                stack, cases = [0], [0]
            continue
        if char == "\n" and per_line:
            stack, cases = [0], [0]
            index += 1
            continue
        if context == "`":
            if char == "`":
                stack.pop()
                cases.pop()
                word_goes_on = index + 1
            index += 1
            continue
        if context == '"':
            if char == '"' or (char == "$" and command.startswith("{", index + 1)) or (
                    command.startswith("$(", index)) or char == "`":
                pass
            else:
                index += 1
                continue
        if joiner in _ARITHMETIC_JOINERS and (command.startswith(("$((", "$["), index) or (
                command.startswith("((", index) and context != '"' and before in _COMMAND_START_CHARS)) and (
                (end := _arithmetic_end(command, index, closes)) > 0):
            index = end
            word_goes_on = end if char == "$" else -1
            continue
        if char == "$" and command.startswith("$", index + 1):
            index += 2
        elif char == "$" and command.startswith("{", index + 1):
            stack.append("{")
            cases.append(0)
            index += 2
        elif command.startswith("$(", index):
            stack.append(1)
            cases.append(0)
            index += 2
        elif char == "`":
            stack.append("`")
            cases.append(0)
            index += 1
        elif context == '"':
            stack.pop()
            cases.pop()
            index += 1
        elif char == "'" or command.startswith("$'", index):
            index = _quote_end(command, index + 1 + (char == "$"), char == "$", per_line)
        elif char == '"':
            stack.append('"')
            cases.append(0)
            index += 1
        elif context == "{" and char == "}":
            stack.pop()
            cases.pop()
            index += 1
        elif context == "{":
            index += 1
        elif char == "#" and (before in _COMMAND_START_CHARS or (before == ")" and index != word_goes_on)):
            newline = command.find("\n", index)
            index = length if newline < 0 else newline
        elif (word := _CASE_WORD.match(command, index)) and before in _COMMAND_START_CHARS:
            cases[-1] += 1 if word.group(1) == "case" else -1 if cases[-1] else 0
            index = word.end()
        elif char in "()" and context != 0 and not cases[-1]:
            if char == "(":
                stack[-1] += 1
            elif context == 1:
                stack.pop()
                cases.pop()
                word_goes_on = index + 1
            else:
                stack[-1] -= 1
            index += 1
        elif char == "<" and before != "<" and (heredoc := _HEREDOC_START.match(command, index)) and (
                unquoted_heredocs or heredoc.group(2) != _unquote(heredoc.group(2))):
            word = heredoc.group(2)
            heredocs.append((_unquote(word), heredoc.group(1) == "-", word != _unquote(word)))
            index = heredoc.end()
        else:
            index += 1
    pieces.append(command[start:])
    return "".join(pieces)


def _arithmetic_end(command: str, index: int, closes: dict[str, dict[int, int]]) -> int:
    close = "]" if command.startswith("$[", index) else ")"
    index += 2 if close == "]" or command[index] == "(" else 3
    found = _first_close(command, index, "[" if close == "]" else "(", close, closes.setdefault(close, {}))
    if found < 0:
        return -1
    if close == "]":
        return found + 1
    return found + 2 if command.startswith(")", found + 1) else -1


def _first_close(command: str, index: int, opener: str, close: str, known: dict[int, int]) -> int:
    length = len(command)
    waiting: list[list[int]] = [[]]
    while True:
        if index >= length:
            found = -1
        elif index in known:
            found = known[index]
        elif command[index] == close:
            found = index
        else:
            waiting[-1].append(index)
            char = command[index]
            if char == opener:
                waiting.append([])
                index += 1
            else:
                index = _arithmetic_token_end(command, index, char)
            continue
        while True:
            for position in waiting.pop():
                known[position] = found
            if not waiting:
                return found
            if found >= 0:
                index = found + 1
                break


def _arithmetic_token_end(command: str, index: int, char: str) -> int:
    if char == "\\":
        return index + 2
    if char == "'":
        return _quote_end(command, index + 1, False, False)
    if char == '"':
        index += 1
        length = len(command)
        while index < length and command[index] != '"':
            index += 2 if command[index] == "\\" else 1
        return index + 1
    return index + 1


def _quote_end(command: str, index: int, escapes: bool, per_line: bool) -> int:
    length = len(command)
    while index < length:
        char = command[index]
        if char == "'":
            return index + 1
        if char == "\n" and per_line:
            return index
        index += 2 if escapes and char == "\\" else 1
    return length


def _joined_heredoc_bodies(command: str, index: int, heredocs: list[tuple[str, bool, bool]], joiner: str,
                           pieces: list[str]) -> int:
    length = len(command)
    for delimiter, tabs, quoted in heredocs:
        while index < length:
            line = ""
            while index < length:
                end = command.find("\n", index)
                end = length if end < 0 else end
                physical = command[index:end]
                index = end + 1
                if quoted or (len(physical) - len(physical.rstrip(joiner))) % 2 == 0 or index > length:
                    line += physical
                    break
                line += physical[:-1]
            pieces.append(line + "\n")
            if (line.lstrip("\t") if tabs else line) == delimiter:
                break
    return min(index, length)


def _joined_outside_single_quotes(command: str) -> str:
    parts = _SINGLE_QUOTED.split(command)
    return "".join(_CONTINUATION["`"].sub("", part) if index % 2 == 0 else part
                   for index, part in enumerate(parts))


def _as_written_and_joined(command: str, joiners: Sequence[str]) -> tuple[str, ...]:
    joiners = [joiner for joiner in joiners if _CONTINUATION[joiner].search(command)]
    if not joiners:
        return (command,)
    readings = [command]
    texts = [command, command.replace("\r\n", "\n")] if "\r\n" in command else [command]
    for joiner in joiners:
        for text in texts:
            for per_line, unquoted_heredocs in ((False, True), (True, True), (True, False)):
                joined = _joined_lines(text, per_line, joiner, unquoted_heredocs)
                if joined not in readings:
                    readings.append(joined)
        if joiner == "`":
            joined = _joined_outside_single_quotes(command)
            if joined not in readings:
                readings.append(joined)
    return tuple(readings)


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
            try:
                if globs_naming_sensitive(value, bare_names=True):
                    return _reason(value)
            except _GlobBudgetSpent:
                return _GLOB_BUDGET_REFUSAL
        return None
    if tool in SHELL_TOOLS:
        readings = _as_written_and_joined(tool_input.get("command") or "", _JOINERS[tool])
        for text in readings:
            oversized = _refusal_for_too_many_bracket_classes(text)
            if oversized:
                return oversized
            for path in paths_in_command(text):
                if is_sensitive(path):
                    return _reason(path)
            try:
                globs = globs_naming_sensitive(text)
            except _GlobBudgetSpent:
                return _GLOB_BUDGET_REFUSAL
            if globs:
                return _reason(globs[0])
        for text in readings:
            why = refusal_for_command(text)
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

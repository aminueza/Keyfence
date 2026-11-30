from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import NamedTuple

SEPARATORS = r"""\s"'`,;{}()\[\]<>\\\x00-\x1f\ud800-\udfff�"""
EDGES = "/:#@$+~*%=?&|"
TRIMMED = ".:=!?&"
PASSWORD_FLAG = "-p"

_SEPARATOR = re.compile(f"[{SEPARATORS}]")
_WIDE_SEPARATOR = re.compile(
    rb"\xc2[\x85\xa0]|\xe1\x9a\x80|\xe2\x80[\x80-\x8a\xa8\xa9\xaf]|\xe2\x81\x9f|\xe3\x80\x80"
    rb"|\xef\xbf\xbd|\xed[\xa0-\xbf][\x80-\xbf]")
_WIDE_VISIBLE = (0xED, 0xEF)


def _marks(belongs) -> bytes:
    return bytes(49 if belongs(code) else 48 for code in range(256))


def _ascii(belongs) -> bytes:
    return _marks(lambda code: code < 128 and belongs(chr(code)))


_IS_SEPARATOR = _ascii(_SEPARATOR.fullmatch)
_IS_TOKEN = _marks(lambda code: _IS_SEPARATOR[code] == 48)
_IS_VISIBLE = _ascii(lambda char: _SEPARATOR.fullmatch(char) and not char.isspace())
_IS_BORDER = _ascii(lambda char: _SEPARATOR.fullmatch(char) or char in EDGES)
_IS_TRIMMED = _ascii(TRIMMED.__contains__)
_IS_FLAG = [_ascii(char.__eq__) for char in PASSWORD_FLAG]
_IS_CHAR_START = _marks(lambda code: not 0x80 <= code < 0xC0)
_NONZERO = bytes(1 if code else 0 for code in range(256))
_BITS = tuple(tuple(bit for bit in range(8) if code >> bit & 1) for code in range(256))


class Shape(NamedTuple):
    first: int
    length: int
    last: int


def _narrow(match: re.Match) -> bytes:
    found = match.group()
    return (b"\0" if found[0] in _WIDE_VISIBLE else b" ") * len(found)


def _plain(data: bytes) -> bytes:
    return data if data.isascii() else _WIDE_SEPARATOR.sub(_narrow, data)


def shape_of(value: str) -> Shape | None:
    try:
        data = value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    marks = _plain(data).translate(_IS_TOKEN)
    if b"0" not in marks:
        return None
    first = len(marks) - len(marks.lstrip(marks[:1]))
    last = len(marks) - len(marks.rstrip(marks[-1:]))
    return Shape(first if marks[:1] == b"1" else -first, len(marks), last if marks[-1:] == b"1" else -last)


def is_shape(shape) -> bool:
    if not (isinstance(shape, (list, tuple)) and len(shape) == 3 and all(type(part) is int for part in shape)):
        return False
    first, length, last = shape
    if not (0 < abs(first) <= length and 0 < abs(last) <= length):
        return False
    if abs(first) == length or abs(last) == length:
        return first == last == -length
    return abs(first) + abs(last) < length or (abs(first) + abs(last) == length and (first > 0) != (last > 0))


def _fill(seed: int, through: int, up: bool) -> int:
    step = 1
    while seed and through:
        seed |= through & (seed << step if up else seed >> step)
        through &= through << step if up else through >> step
        step *= 2
    return seed


def _positions(bits: int) -> Iterator[int]:
    raw = bits.to_bytes((bits.bit_length() + 7) // 8, "little")
    nonzero = raw.translate(_NONZERO)
    at = nonzero.find(1)
    while at >= 0:
        for bit in _BITS[raw[at]]:
            yield at * 8 + bit
        at = nonzero.find(1, at + 1)


class _Runs:
    def __init__(self, single: int):
        self._known = {1: single}

    def of(self, size: int) -> int:
        known = self._known
        if size not in known:
            half = size // 2
            known[size] = self.of(half) & (self.of(size - half) >> half)
        return known[size]


class _Layout:
    def __init__(self, data: bytes):
        self._data = data
        self._reversed = _plain(data)[::-1]
        self._top = 1 << (len(data) - 1)
        self.token = token = self._mask(_IS_TOKEN)
        self.separator = token ^ (self._top * 2 - 1)
        self.token_runs = _Runs(token)
        self.separator_runs = _Runs(self.separator)
        border = self._mask(_IS_BORDER)
        trimmed = self._mask(_IS_TRIMMED)
        starts = token & ((border << 1) | 1)
        starts |= (_fill(starts & trimmed, trimmed, True) << 1) & token
        flagged = starts
        for offset, marks in enumerate(_IS_FLAG):
            flagged &= self._mask(marks) >> offset
        self.starts = starts | ((flagged << len(_IS_FLAG)) & token)
        ends = token & ((border >> 1) | self._top)
        self.ends = ends | ((_fill(ends & trimmed, trimmed, False) >> 1) & token)
        self._visible: tuple[int, int] | None = None
        self._heads: dict[tuple[int, bool], int] = {}
        self._tails: dict[tuple[int, bool], int] = {}

    def _mask(self, marks: bytes, data: bytes | None = None) -> int:
        return int((self._reversed if data is None else data[::-1]).translate(marks), 2)

    def _visible_edges(self) -> tuple[int, int]:
        if self._visible is None:
            visible = self._mask(_IS_VISIBLE)
            char_starts = self._mask(_IS_CHAR_START, self._data)
            self._visible = (visible & char_starts, visible & ((char_starts >> 1) | self._top))
        return self._visible

    def _head(self, first: int, whole: bool) -> int:
        if first > 0:
            return self.starts & self.token_runs.of(first) & (self.separator >> first)
        run = self._visible_edges()[0] & self.separator_runs.of(-first)
        return run if whole else run & (self.token >> -first)

    def _tail(self, last: int, whole: bool) -> int:
        if last > 0:
            return self.ends & (self.token_runs.of(last) << (last - 1)) & (self.separator << last)
        if whole:
            return self._visible_edges()[1]
        return self._visible_edges()[1] & (self.separator_runs.of(-last) << (-last - 1)) & (self.token << -last)

    def hits(self, shape: Shape) -> int:
        whole = -shape.first == shape.length
        head = (shape.first, whole)
        if head not in self._heads:
            self._heads[head] = self._head(*head)
        tail = (shape.last, whole)
        if tail not in self._tails:
            self._tails[tail] = self._tail(*tail)
        return self._heads[head] & (self._tails[tail] >> (shape.length - 1))


def shaped_windows(text: str, shapes: Iterable[Shape]) -> set[str]:
    data = text.encode("utf-8", "surrogatepass")
    fitting = [shape for shape in shapes if shape.length <= len(data)]
    if not fitting:
        return set()
    layout = _Layout(data)
    windows: set[bytes] = set()
    for shape in fitting:
        hits = layout.hits(shape)
        if hits:
            windows.update(data[at:at + shape.length] for at in _positions(hits))
    return {window.decode("utf-8", "surrogateescape") for window in windows}

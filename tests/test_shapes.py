import random

import pytest

from keyfence.detectors import _TOKEN_SPLIT, _VAULT_PIECE_SPLIT
from keyfence.shapes import EDGES, PASSWORD_FLAG, TRIMMED, Shape, is_shape, shape_of, shaped_windows

EVERY_CHAR = "".join(map(chr, range(0x110000)))


def encoded(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


def is_separator(char: str) -> bool:
    return bool(_TOKEN_SPLIT.fullmatch(char))


def test_the_shape_and_the_token_split_agree_on_every_separator():
    separators = set("".join(_TOKEN_SPLIT.findall(EVERY_CHAR)))
    assert len(separators) > 2048
    for char in separators - {chr(code) for code in range(0xD800, 0xE000)}:
        assert shape_of("ab" + char + "cd") == (2, 4 + len(encoded(char)), 2), hex(ord(char))
    others = "".join(char for char in EVERY_CHAR if char not in separators)
    assert shape_of(others) is None
    for code in (0xD800, 0xDBFF, 0xDC00, 0xDC80, 0xDFFF):
        assert shaped_windows("ab" + chr(code) + "cd", [Shape(2, 7, 2)]) == {
            encoded("ab" + chr(code) + "cd").decode("utf-8", "surrogateescape")}


def test_every_character_that_splits_a_vault_piece_is_a_window_edge():
    assert {char for char in map(chr, range(128)) if _VAULT_PIECE_SPLIT.fullmatch(char)} <= set(EDGES)
    assert not any(is_separator(char) for char in EDGES + TRIMMED + PASSWORD_FLAG)


@pytest.mark.parametrize("value, shape", [
    ("correct" + " horse battery", (7, 21, 7)),
    ("Pa" + ";ss,w0rd(x)9", (2, 14, 1)),
    ("aB3" + '"xK9qLmN2', (3, 12, 8)),
    ("aB3" + "\\xK9qLmN2", (3, 12, 8)),
    ("line one" + "\nline two", (4, 17, 3)),
    (";lead" + "ing secret", (-1, 15, 6)),
    ("trail" + "ing secret;", (8, 16, -1)),
    ('"aB3 xK9' + 'qLmN2"', (-1, 14, -1)),
    ("( aB3 xK9" + "qLmN2 )]", (-2, 17, -3)),
    ("(;)," * 3, (-12, 12, -12)),
    ("senha" + " çã segura", (5, 17, 6)),
    ("chave" + "　secreta", (5, 15, 7)),
    ("�" + "abc defgh", (-3, 12, 5)),
])
def test_a_value_that_holds_a_separator_has_a_shape(value, shape):
    assert shape_of(value) == shape and is_shape(list(shape))


@pytest.mark.parametrize("value", ["aB3xK9" + "qLmN2pQ7", "user:p4ss@" + "host/path?x=1", "senhação", "",
                                   "abc" + chr(0xD83D) + " defgh", "abc" + chr(0xDCFF) + " defgh"])
def test_a_value_with_no_separator_or_with_a_lone_surrogate_has_no_shape(value):
    assert shape_of(value) is None


@pytest.mark.parametrize("shape", [
    "7, 21, 7", {"first": 7}, [7, 21], [7, 21, 7, 0], [7.0, 21, 7], [True, 21, 7], ["7", 21, 7], [7, 21, None],
    [0, 21, 7], [7, 21, 0], [22, 21, 7], [7, 21, -22], [21, 21, 21], [-21, 21, 7], [7, 21, -21], [15, 21, 7],
    [7, 14, 7], [-7, 14, -7], [7, -21, 7],
])
def test_a_malformed_shape_is_refused(shape):
    assert not is_shape(shape)


def plain_shape(value: str):
    runs = []
    for char in value:
        kind = not is_separator(char)
        if runs and runs[-1][0] == kind:
            runs[-1][1] += len(encoded(char))
        else:
            runs.append([kind, len(encoded(char))])
    if all(kind for kind, _size in runs):
        return None
    sign = {True: 1, False: -1}
    return (sign[runs[0][0]] * runs[0][1], len(encoded(value)), sign[runs[-1][0]] * runs[-1][1])


def plain_starts(text: str) -> set[int]:
    size = len(text)
    starts = set()
    for at in range(size):
        if not is_separator(text[at]) and (at == 0 or is_separator(text[at - 1]) or text[at - 1] in EDGES):
            starts.add(at)
            while at < size and text[at] in TRIMMED:
                at += 1
                if at < size and not is_separator(text[at]):
                    starts.add(at)
    skip = len(PASSWORD_FLAG)
    return starts | {at + skip for at in starts
                     if text.startswith(PASSWORD_FLAG, at) and at + skip < size and not is_separator(text[at + skip])}


def plain_ends(text: str) -> set[int]:
    size = len(text)
    ends = set()
    for at in range(1, size + 1):
        if not is_separator(text[at - 1]) and (at == size or is_separator(text[at]) or text[at] in EDGES):
            ends.add(at)
            while at > 0 and text[at - 1] in TRIMMED:
                at -= 1
                if at > 0 and not is_separator(text[at - 1]):
                    ends.add(at)
    return ends


def plain_windows(text: str, shapes) -> set[str]:
    starts, ends = plain_starts(text), plain_ends(text)
    found = set()
    for start in range(len(text)):
        for end in range(start + 1, len(text) + 1):
            shape = plain_shape(text[start:end])
            if shape not in shapes:
                continue
            opens = start in starts if shape[0] > 0 else not text[start].isspace()
            closes = end in ends if shape[2] > 0 else not text[end - 1].isspace()
            if opens and closes:
                found.add(encoded(text[start:end]).decode("utf-8", "surrogateescape"))
    return found


LETTERS = list("abcxyz019") * 3 + list("  ..!!,;:==??&&--pp/@#$+~*%|\"'`()[]{}<>\\\n\t") + [
    "é", "中", "文", "　", "�", "\udc80", "\ud83d", "\x85", "\xa0", " ", "\U0001f511", "\x00"]


def test_the_window_search_offers_what_the_plain_definition_of_a_window_gives():
    rng = random.Random(323)
    seen = 0
    for _ in range(3000):
        text = "".join(rng.choice(LETTERS) for _ in range(rng.randint(0, 40)))
        shapes = set()
        for _ in range(rng.randint(1, 4)):
            start = rng.randint(0, max(0, len(text) - 1))
            shape = plain_shape(text[start:start + rng.randint(2, 14)])
            if shape is not None and rng.random() < 0.7:
                shapes.add(shape)
            else:
                first, last = rng.choice([1, 2, 3, -1, -2]), rng.choice([1, 2, 3, -1, -2])
                shapes.add((first, abs(first) + abs(last) + rng.randint(1, 9), last))
        expected = plain_windows(text, shapes)
        seen += len(expected)
        assert shaped_windows(text, [Shape(*shape) for shape in shapes]) == expected, (text, shapes)
    assert seen > 2000


def test_a_text_shorter_than_every_shape_offers_nothing():
    assert shaped_windows("ab cd", [Shape(7, 21, 7)]) == set()
    assert shaped_windows("", [Shape(1, 3, 1)]) == set()
    assert shaped_windows("correct horse battery", []) == set()


def test_runs_of_any_length_are_matched():
    first, last = "a" * 1000, "b" * 777
    value = first + " mid dle " + last
    text = "x " + value + ". " + value[1:] + " " + value + "z"
    assert shape_of(value) == (1000, len(value), 777)
    assert shaped_windows(text, [shape_of(value)]) == {value}


def test_a_long_run_of_trimmed_characters_does_not_hide_a_window():
    value = "correct" + " horse battery"
    text = "." * 5000 + value + "!" * 5000 + " and " + "?" * 300 + PASSWORD_FLAG + value + "." * 300
    assert shaped_windows(text, [shape_of(value)]) == {value}

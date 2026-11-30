from __future__ import annotations

import argparse
import datetime
import re
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
CHANGELOG = "CHANGELOG.md"
FRAGMENTS = "changelog.d"
UNRELEASED = "Unreleased"
HEADING = re.compile(r"^## (\S+).*$", re.M)
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
MARKDOWN_HEADING = re.compile(r"\s*(?:- )?#{1,6}(?:\s|$)")


class Changelog(NamedTuple):
    head: str
    entries: str
    tail: str
    sections: tuple[str, ...]


def parse(text: str) -> Changelog:
    headings = list(HEADING.finditer(text))
    sections = tuple(match.group(1) for match in headings)
    if UNRELEASED not in sections:
        cut = headings[0].start() if headings else len(text)
        return Changelog(text[:cut], "", text[cut:], sections)
    index = sections.index(UNRELEASED)
    end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
    return Changelog(text[:headings[index].start()], text[headings[index].end():end].strip(), text[end:], sections)


def visible(folder: Path) -> list[Path]:
    if not folder.is_dir():
        return []
    return sorted((path for path in folder.iterdir() if not path.name.startswith(".")), key=lambda path: path.name)


def is_fragment(path: Path) -> bool:
    return path.suffix == ".md" and path.is_file()


def fragments(folder: Path) -> list[Path]:
    return [path for path in visible(folder) if is_fragment(path)]


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def defects(text: str) -> list[str]:
    if not text.strip():
        return ["the file is empty"]
    found = []
    for number, line in enumerate(text.removesuffix("\n").split("\n"), 1):
        if MARKDOWN_HEADING.match(line):
            found.append(f"line {number} is a heading")
        elif number == 1 and not line.startswith("- "):
            found.append("line 1 does not start with '- '")
        elif not line.startswith("- ") and not (line.startswith("  ") and line.strip()):
            found.append(f"line {number} is neither a new bullet nor indented by two spaces")
    if not text.endswith("\n"):
        found.append("the file does not end with a newline")
    return found


def problems(folder: Path) -> list[str]:
    found = []
    for path in visible(folder):
        name = f"{folder.name}/{path.name}"
        if not is_fragment(path):
            found.append(f"{name}: this is not a .md file")
            continue
        try:
            text = read(path)
        except UnicodeDecodeError:
            found.append(f"{name}: the file is not UTF-8 text")
            continue
        found += [f"{name}: {defect}" for defect in defects(text)]
    return found


def pending(log: Changelog, folder: Path) -> str:
    parts = [log.entries] + [read(path).rstrip("\n") for path in fragments(folder)]
    return "\n".join(part for part in parts if part)


def released(log: Changelog, version: str, date: str, entries: str) -> str:
    head = log.head
    if head and not head.endswith("\n\n"):
        head = head.rstrip("\n") + "\n\n"
    tail = f"\n{log.tail}" if log.tail else ""
    return f"{head}## {version} ({date})\n\n{entries}\n{tail}"


def rewrite(path: Path, text: str) -> None:
    newline = "\r\n" if b"\r\n" in path.read_bytes() else "\n"
    path.write_text(text, encoding="utf-8", newline=newline)


def today() -> str:
    return datetime.date.today().isoformat()


def version(value: str) -> str:
    if not VERSION.fullmatch(value):
        raise argparse.ArgumentTypeError(f"{value!r} is not an X.Y.Z version")
    return value


def day(value: str) -> str:
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%d").date().isoformat()
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a YYYY-MM-DD date") from None


def arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="changelog.py",
        description=f"Print the pending changelog entries: the {UNRELEASED} section of {CHANGELOG}, then the files of {FRAGMENTS}/.",
    )
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("check", help=f"check the files of {FRAGMENTS}/ and name each one that is not a valid entry")
    release = commands.add_parser("release", help=f"move the pending entries into the X.Y.Z section of {CHANGELOG}")
    release.add_argument("version", type=version, metavar="X.Y.Z")
    release.add_argument("--date", type=day, metavar="YYYY-MM-DD", help="the date of the release, today by default")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    args = arguments(argv)
    folder = root / FRAGMENTS
    found = problems(folder)
    if found:
        raise SystemExit("\n".join(found))
    if args.command == "check":
        return 0
    path = root / CHANGELOG
    log = parse(path.read_text(encoding="utf-8"))
    entries = pending(log, folder)
    if args.command is None:
        if entries:
            sys.stdout.reconfigure(encoding="utf-8")
            print(entries)
        return 0
    if args.version in log.sections:
        raise SystemExit(f"{CHANGELOG} already has a section for {args.version}")
    if not entries:
        raise SystemExit(f"nothing to release: {CHANGELOG} has no entry under {UNRELEASED} and {FRAGMENTS}/ has no fragment")
    date = args.date or today()
    moved = fragments(folder)
    rewrite(path, released(log, args.version, date, entries))
    for fragment in moved:
        fragment.unlink()
    print(f"{CHANGELOG} now has a section for {args.version} ({date}); "
          f"removed {len(moved)} fragment{'' if len(moved) == 1 else 's'} from {FRAGMENTS}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

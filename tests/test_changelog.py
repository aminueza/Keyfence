import datetime
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from keyfence import __version__

ROOT = Path(__file__).resolve().parent.parent
RELEASE = re.compile(r"^\d+\.\d+\.\d+$")
LONG_S = chr(0x17F)


def tool(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


changelog = tool("changelog")
release_notes = tool("release_notes")

SAMPLE = """# Changelog

## Unreleased

- an entry that is already here
  with a second line
- another entry that is already here

## 0.8.0 (2026-09-28)

- the newest thing
- and another

## 0.7.0 (2026-09-24)

- the older thing
"""

RELEASED = """# Changelog

## 0.9.0 (2026-09-29)

- an entry that is already here
  with a second line
- another entry that is already here
- the first fragment
- the second fragment
  with a second line
- a second bullet in the same file

## 0.8.0 (2026-09-28)

- the newest thing
- and another

## 0.7.0 (2026-09-24)

- the older thing
"""

EMPTY_UNRELEASED = SAMPLE.replace("""- an entry that is already here
  with a second line
- another entry that is already here

""", "")
NO_UNRELEASED = EMPTY_UNRELEASED.replace("## Unreleased\n\n", "")
RELEASE_0_9_0 = ["release", "0.9.0", "--date", "2026-09-29"]


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "CHANGELOG.md").write_text(SAMPLE, encoding="utf-8")
    (tmp_path / "changelog.d").mkdir()
    (tmp_path / "changelog.d" / ".gitkeep").write_text("")
    return tmp_path


def fragment(root, name, text):
    path = root / "changelog.d" / name
    path.write_text(text, encoding="utf-8")
    return path


def two_fragments(root):
    fragment(root, "323-second.md", "- the second fragment\n  with a second line\n- a second bullet in the same file\n")
    fragment(root, "301-first.md", "- the first fragment\n")


def changelog_of(root):
    return (root / "CHANGELOG.md").read_text(encoding="utf-8")


def files_of(root):
    return sorted(path.name for path in (root / "changelog.d").iterdir())


def refusal(argv, root):
    with pytest.raises(SystemExit) as exc:
        changelog.main(argv, root)
    return exc.value.code


def run_script(root, *argv, **env):
    script = root / "tools" / "changelog.py"
    script.parent.mkdir()
    shutil.copy(ROOT / "tools" / "changelog.py", script)
    return subprocess.run([sys.executable, str(script), *argv], capture_output=True, text=True,
                          encoding="utf-8", env={**os.environ, **env})


def test_the_fragments_of_the_repository_are_valid(capsys):
    assert changelog.main(["check"]) == 0
    assert capsys.readouterr() == ("", "")


def test_the_fragments_folder_of_the_repository_holds_a_gitkeep():
    assert (ROOT / "changelog.d" / ".gitkeep").is_file()


def test_a_release_version_leaves_no_fragment_behind():
    if not RELEASE.match(__version__):
        return
    left = [path.name for path in changelog.fragments(ROOT / "changelog.d")]
    assert not left, (f"changelog.d/ still holds {left}: their entries belong in the {__version__} section of "
                      "CHANGELOG.md, and the files must go")


def test_no_argument_on_the_repository_prints_its_pending_entries(capsys):
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased = text.partition("## Unreleased\n")[2].partition("\n## ")[0].strip()
    files = sorted((ROOT / "changelog.d").glob("*.md"), key=lambda path: path.name)
    parts = [unreleased] + [path.read_text(encoding="utf-8").strip() for path in files]
    assert changelog.main([]) == 0
    assert capsys.readouterr().out.strip() == "\n".join(part for part in parts if part)


def test_a_release_on_a_copy_of_the_repository_writes_what_no_argument_prints(tmp_path, capsys):
    shutil.copy(ROOT / "CHANGELOG.md", tmp_path / "CHANGELOG.md")
    shutil.copytree(ROOT / "changelog.d", tmp_path / "changelog.d")
    fragment(tmp_path, "an-entry-of-this-test.md", "- an entry that this test adds\n")
    before = changelog_of(tmp_path)
    assert changelog.main([], tmp_path) == 0
    printed = capsys.readouterr().out
    assert "- an entry that this test adds\n" in printed
    assert changelog.main(["release", "99.0.0", "--date", "2099-01-01"], tmp_path) == 0
    after = changelog_of(tmp_path)
    assert release_notes.section(after, "v99.0.0") == printed.strip()
    assert "Unreleased" not in changelog.parse(after).sections
    released = next(match for match in release_notes.HEADING.finditer(before) if match.group(1) != "Unreleased")
    assert after.startswith(f"{before[:before.index('## ')]}## 99.0.0 (2099-01-01)\n\n")
    assert after.endswith(f"\n\n{before[released.start():]}")
    assert files_of(tmp_path) == [".gitkeep"]


def test_release_adds_the_fragments_in_file_name_order_after_the_entries_already_there(repo, capsys):
    two_fragments(repo)
    assert changelog.main(RELEASE_0_9_0, repo) == 0
    assert changelog_of(repo) == RELEASED
    assert files_of(repo) == [".gitkeep"]
    assert capsys.readouterr().out == ("CHANGELOG.md now has a section for 0.9.0 (2026-09-29); "
                                       "removed 2 fragments from changelog.d/\n")


def test_release_notes_reads_the_section_that_release_wrote(repo, monkeypatch):
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    two_fragments(repo)
    changelog.main(RELEASE_0_9_0, repo)
    text = changelog_of(repo)
    assert release_notes.section(text, "v0.9.0") == RELEASED.partition("(2026-09-29)\n\n")[2].partition("\n\n## ")[0]
    assert release_notes.summary(text, "v0.9.0") == (
        "an entry that is already here with a second line; another entry that is already here; "
        "and 3 more changes. Full notes in CHANGELOG.md.")
    assert release_notes.section(text, "v0.8.0") == "- the newest thing\n- and another"


def test_release_with_no_fragment_renames_the_unreleased_section(repo, capsys):
    assert changelog.main(RELEASE_0_9_0, repo) == 0
    assert changelog_of(repo) == SAMPLE.replace("## Unreleased", "## 0.9.0 (2026-09-29)")
    assert files_of(repo) == [".gitkeep"]
    assert capsys.readouterr().out.endswith("removed 0 fragments from changelog.d/\n")


def test_release_with_an_empty_unreleased_section_takes_the_fragments(repo, capsys):
    (repo / "CHANGELOG.md").write_text(EMPTY_UNRELEASED, encoding="utf-8")
    fragment(repo, "301-first.md", "- the first fragment\n")
    assert changelog.main(RELEASE_0_9_0, repo) == 0
    assert changelog_of(repo) == EMPTY_UNRELEASED.replace(
        "## Unreleased\n", "## 0.9.0 (2026-09-29)\n\n- the first fragment\n")
    assert capsys.readouterr().out.endswith("removed 1 fragment from changelog.d/\n")


def test_release_with_no_unreleased_section_opens_the_version_at_the_top_of_the_list(repo):
    (repo / "CHANGELOG.md").write_text(NO_UNRELEASED, encoding="utf-8")
    two_fragments(repo)
    assert changelog.main(RELEASE_0_9_0, repo) == 0
    assert changelog_of(repo) == RELEASED.replace("""- an entry that is already here
  with a second line
- another entry that is already here
""", "")
    assert files_of(repo) == [".gitkeep"]


@pytest.mark.parametrize("text", ["# Changelog\n", "# Changelog\n\n", "# Changelog", ""])
def test_release_opens_the_first_section_of_a_changelog_that_has_none(repo, text):
    (repo / "CHANGELOG.md").write_text(text, encoding="utf-8")
    fragment(repo, "301-first.md", "- the first fragment\n")
    assert changelog.main(RELEASE_0_9_0, repo) == 0
    title = "# Changelog\n\n" if text else ""
    assert changelog_of(repo) == f"{title}## 0.9.0 (2026-09-29)\n\n- the first fragment\n"


def test_release_of_an_unreleased_section_that_ends_the_file(repo):
    (repo / "CHANGELOG.md").write_text("# Changelog\n\n## Unreleased\n\n- an entry\n", encoding="utf-8")
    fragment(repo, "301-first.md", "- the first fragment\n")
    assert changelog.main(RELEASE_0_9_0, repo) == 0
    assert changelog_of(repo) == "# Changelog\n\n## 0.9.0 (2026-09-29)\n\n- an entry\n- the first fragment\n"


def test_release_dates_the_section_today_when_no_date_is_given(repo, monkeypatch):
    monkeypatch.setattr(changelog, "today", lambda: "2026-10-01")
    assert changelog.main(["release", "0.9.0"], repo) == 0
    assert changelog_of(repo).startswith("# Changelog\n\n## 0.9.0 (2026-10-01)\n\n- an entry that is already here\n")


def test_today_is_the_iso_date_of_the_day():
    before = datetime.date.today().isoformat()
    assert changelog.today() in {before, datetime.date.today().isoformat()}


def test_release_writes_a_date_without_padding_in_iso_form(repo):
    assert changelog.main(["release", "0.9.0", "--date", "2026-9-5"], repo) == 0
    assert "## 0.9.0 (2026-09-05)\n" in changelog_of(repo)


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_release_keeps_the_line_endings_of_the_changelog(repo, newline):
    (repo / "CHANGELOG.md").write_bytes(SAMPLE.replace("\n", newline).encode())
    two_fragments(repo)
    assert changelog.main(RELEASE_0_9_0, repo) == 0
    assert (repo / "CHANGELOG.md").read_bytes() == RELEASED.replace("\n", newline).encode()


def test_release_keeps_text_that_is_not_ascii(repo):
    (repo / "CHANGELOG.md").write_text(SAMPLE.replace("the older thing", f"the older thing .{LONG_S}sh"), encoding="utf-8")
    fragment(repo, "301-first.md", f"- a path with a long s, .{LONG_S}sh\n")
    assert changelog.main(RELEASE_0_9_0, repo) == 0
    data = (repo / "CHANGELOG.md").read_bytes()
    assert data.count(f".{LONG_S}sh".encode("utf-8")) == 2


@pytest.mark.parametrize("version", ["0.8.0", "0.7.0"])
def test_release_refuses_a_version_that_already_has_a_section(repo, version):
    two_fragments(repo)
    assert refusal(["release", version], repo) == f"CHANGELOG.md already has a section for {version}"
    assert changelog_of(repo) == SAMPLE
    assert files_of(repo) == [".gitkeep", "301-first.md", "323-second.md"]


@pytest.mark.parametrize("text", [EMPTY_UNRELEASED, NO_UNRELEASED, "# Changelog\n"])
def test_release_refuses_when_there_is_no_entry_at_all(repo, text):
    (repo / "CHANGELOG.md").write_text(text, encoding="utf-8")
    assert refusal(RELEASE_0_9_0, repo) == (
        "nothing to release: CHANGELOG.md has no entry under Unreleased and changelog.d/ has no fragment")
    assert changelog_of(repo) == text


def test_release_refuses_a_fragment_that_is_not_valid_and_changes_nothing(repo):
    two_fragments(repo)
    fragment(repo, "310-heading.md", "## Fixed\n\n- an entry under a heading\n")
    assert refusal(RELEASE_0_9_0, repo) == (
        "changelog.d/310-heading.md: line 1 is a heading\n"
        "changelog.d/310-heading.md: line 2 is neither a new bullet nor indented by two spaces")
    assert changelog_of(repo) == SAMPLE
    assert files_of(repo) == [".gitkeep", "301-first.md", "310-heading.md", "323-second.md"]


@pytest.mark.parametrize("version", ["0.9", "v0.9.0", "0.9.0.dev0", "0.9.0rc1", "0.9.0 ", "Unreleased", "",
                                     f"0.{chr(0x669)}.0"])
def test_release_refuses_a_version_that_is_not_three_numbers(repo, capsys, version):
    two_fragments(repo)
    assert refusal(["release", version], repo) == 2
    assert f"{version!r} is not an X.Y.Z version" in capsys.readouterr().err
    assert changelog_of(repo) == SAMPLE


@pytest.mark.parametrize("date", ["2026-02-30", "2026-13-01", "29-09-2026", "20260929", "tomorrow", ""])
def test_release_refuses_a_date_that_is_not_a_day(repo, capsys, date):
    two_fragments(repo)
    assert refusal(["release", "0.9.0", "--date", date], repo) == 2
    assert f"{date!r} is not a YYYY-MM-DD date" in capsys.readouterr().err
    assert changelog_of(repo) == SAMPLE


def test_release_needs_a_version(repo, capsys):
    assert refusal(["release"], repo) == 2
    assert "X.Y.Z" in capsys.readouterr().err


def test_an_unknown_command_is_refused(repo, capsys):
    assert refusal(["publish"], repo) == 2
    assert "invalid choice" in capsys.readouterr().err


@pytest.mark.parametrize("text, defects", [
    ("", ["the file is empty"]),
    ("\n  \n", ["the file is empty"]),
    ("an entry with no bullet\n", ["line 1 does not start with '- '"]),
    ("* another kind of bullet\n", ["line 1 does not start with '- '"]),
    ("-no space after the dash\n", ["line 1 does not start with '- '"]),
    ("  - an indented first line\n", ["line 1 does not start with '- '"]),
    ("\n- a blank first line\n", ["line 1 does not start with '- '"]),
    ("- an entry\nand a line that is not indented\n", ["line 2 is neither a new bullet nor indented by two spaces"]),
    ("- an entry\n and a line with one space\n", ["line 2 is neither a new bullet nor indented by two spaces"]),
    ("- an entry\n\tand a line with a tab\n", ["line 2 is neither a new bullet nor indented by two spaces"]),
    ("- an entry\n\n- and a blank line before the next\n", ["line 2 is neither a new bullet nor indented by two spaces"]),
    ("- an entry\n   \n  and a line of spaces before this one\n", ["line 2 is neither a new bullet nor indented by two spaces"]),
    ("- an entry\n\n", ["line 2 is neither a new bullet nor indented by two spaces"]),
    ("## Unreleased\n", ["line 1 is a heading"]),
    ("# 1.0.0\n", ["line 1 is a heading"]),
    ("- an entry\n### Fixed\n- another entry\n", ["line 2 is a heading"]),
    ("- an entry\n  ## and a heading inside it\n", ["line 2 is a heading"]),
    ("- # a heading inside a bullet\n", ["line 1 is a heading"]),
    ("- an entry\n  #\n", ["line 2 is a heading"]),
    ("- an entry", ["the file does not end with a newline"]),
    ("- an entry\n  with a second line", ["the file does not end with a newline"]),
    ("an entry\nwith two bad lines", ["line 1 does not start with '- '",
                                      "line 2 is neither a new bullet nor indented by two spaces",
                                      "the file does not end with a newline"]),
])
def test_a_fragment_that_is_not_valid_gets_each_defect_named(text, defects):
    assert changelog.defects(text) == defects


@pytest.mark.parametrize("text", [
    "- one line\n",
    "- an entry\n  with a second line\n",
    "- an entry\n- a second entry in the same file\n  with a second line\n",
    "- an entry\n  - with a nested bullet\n    and its second line\n",
    "- an entry (issue\n  #153, a number that starts a line)\n",
    "- #153 at the start of a bullet\n",
    "- an entry about `# noqa` and C#\n",
    "- an entry\n  ####### seven of them are not a heading\n",
    f"- a path with a long s, .{LONG_S}sh\n",
])
def test_a_fragment_shaped_like_a_changelog_entry_is_valid(text):
    assert changelog.defects(text) == []


def test_check_names_each_fragment_that_is_not_valid(repo, capsys):
    fragment(repo, "400-valid.md", "- a valid entry\n  with a second line\n")
    fragment(repo, "200-empty.md", "")
    fragment(repo, "500-heading.md", "- an entry\n## Fixed\n")
    fragment(repo, "100-no-bullet.md", "an entry with no bullet\n")
    fragment(repo, "300-not-indented.md", "- an entry\nand a line that is not indented\n")
    fragment(repo, "600-no-newline.md", "- an entry")
    assert refusal(["check"], repo).splitlines() == [
        "changelog.d/100-no-bullet.md: line 1 does not start with '- '",
        "changelog.d/200-empty.md: the file is empty",
        "changelog.d/300-not-indented.md: line 2 is neither a new bullet nor indented by two spaces",
        "changelog.d/500-heading.md: line 2 is a heading",
        "changelog.d/600-no-newline.md: the file does not end with a newline",
    ]
    assert capsys.readouterr().out == ""
    assert len(files_of(repo)) == 7


def test_check_passes_with_no_fragment_and_with_valid_ones(repo, capsys):
    assert changelog.main(["check"], repo) == 0
    two_fragments(repo)
    assert changelog.main(["check"], repo) == 0
    assert capsys.readouterr() == ("", "")
    assert changelog_of(repo) == SAMPLE
    assert files_of(repo) == [".gitkeep", "301-first.md", "323-second.md"]


def test_check_passes_when_the_folder_is_missing(tmp_path):
    assert changelog.main(["check"], tmp_path) == 0


def test_check_names_a_file_that_is_not_a_markdown_file(repo):
    fragment(repo, "notes.txt", "- an entry in a text file\n")
    fragment(repo, "323-second.md.orig", "- a leftover of a merge\n")
    fragment(repo, "UPPER.MD", "- an entry with another suffix\n")
    (repo / "changelog.d" / "drafts.md").mkdir()
    fragment(repo, ".DS_Store", "not an entry")
    assert refusal(["check"], repo).splitlines() == [
        "changelog.d/323-second.md.orig: this is not a .md file",
        "changelog.d/UPPER.MD: this is not a .md file",
        "changelog.d/drafts.md: this is not a .md file",
        "changelog.d/notes.txt: this is not a .md file",
    ]


def test_check_names_a_fragment_that_is_not_utf8(repo):
    (repo / "changelog.d" / "1-latin-1.md").write_bytes(b"- caf\xe9\n")
    (repo / "changelog.d" / "2-utf-16.md").write_bytes("- an entry\n".encode("utf-16"))
    assert refusal(["check"], repo).splitlines() == [
        "changelog.d/1-latin-1.md: the file is not UTF-8 text",
        "changelog.d/2-utf-16.md: the file is not UTF-8 text",
    ]


def test_a_byte_order_mark_and_windows_line_endings_do_not_reach_the_changelog(repo):
    (repo / "CHANGELOG.md").write_bytes(SAMPLE.encode())
    (repo / "changelog.d" / "301-first.md").write_bytes(b"\xef\xbb\xbf- the first fragment\r\n  with a second line\r\n")
    assert changelog.main(["check"], repo) == 0
    assert changelog.main(RELEASE_0_9_0, repo) == 0
    data = (repo / "CHANGELOG.md").read_bytes()
    assert b"- another entry that is already here\n- the first fragment\n  with a second line\n\n## 0.8.0" in data
    assert b"\r" not in data and b"\xef\xbb\xbf" not in data


def test_check_exits_1_and_names_the_fragment_on_stderr(repo):
    fragment(repo, "100-no-bullet.md", "an entry with no bullet\n")
    done = run_script(repo, "check")
    assert (done.returncode, done.stdout) == (1, "")
    assert done.stderr == "changelog.d/100-no-bullet.md: line 1 does not start with '- '\n"


def test_no_argument_prints_the_unreleased_entries_and_then_the_fragments(repo, capsys):
    two_fragments(repo)
    assert changelog.main([], repo) == 0
    assert capsys.readouterr().out == RELEASED.partition("(2026-09-29)\n\n")[2].partition("\n## ")[0]
    assert changelog_of(repo) == SAMPLE
    assert files_of(repo) == [".gitkeep", "301-first.md", "323-second.md"]


def test_no_argument_with_no_fragment_prints_the_unreleased_entries(repo, capsys):
    assert changelog.main([], repo) == 0
    assert capsys.readouterr().out == ("- an entry that is already here\n  with a second line\n"
                                       "- another entry that is already here\n")


@pytest.mark.parametrize("text", [EMPTY_UNRELEASED, NO_UNRELEASED])
def test_no_argument_with_no_unreleased_entry_prints_the_fragments(repo, capsys, text):
    (repo / "CHANGELOG.md").write_text(text, encoding="utf-8")
    two_fragments(repo)
    assert changelog.main([], repo) == 0
    assert capsys.readouterr().out == ("- the first fragment\n- the second fragment\n  with a second line\n"
                                       "- a second bullet in the same file\n")


@pytest.mark.parametrize("text", [EMPTY_UNRELEASED, NO_UNRELEASED])
def test_no_argument_prints_nothing_when_nothing_is_pending(repo, capsys, text):
    (repo / "CHANGELOG.md").write_text(text, encoding="utf-8")
    assert changelog.main([], repo) == 0
    assert capsys.readouterr() == ("", "")


def test_no_argument_names_a_fragment_that_is_not_valid_in_place_of_the_entries(repo, capsys):
    fragment(repo, "100-no-bullet.md", "an entry with no bullet\n")
    assert refusal([], repo) == "changelog.d/100-no-bullet.md: line 1 does not start with '- '"
    assert capsys.readouterr().out == ""


def test_fragments_are_read_in_the_plain_order_of_their_names(repo, capsys):
    (repo / "CHANGELOG.md").write_text(NO_UNRELEASED, encoding="utf-8")
    for name in ("apple.md", "9-nine.md", "Zebra.md", "10-ten.md"):
        fragment(repo, name, f"- the entry of {name}\n")
    assert changelog.main([], repo) == 0
    assert capsys.readouterr().out.splitlines() == [
        "- the entry of 10-ten.md", "- the entry of 9-nine.md", "- the entry of Zebra.md", "- the entry of apple.md"]


def test_the_script_prints_utf8_whatever_the_encoding_of_the_terminal(repo):
    fragment(repo, "301-first.md", f"- a path with a long s, .{LONG_S}sh\n")
    done = run_script(repo, PYTHONIOENCODING="ascii")
    assert (done.returncode, done.stderr) == (0, "")
    assert done.stdout.splitlines()[-1] == f"- a path with a long s, .{LONG_S}sh"

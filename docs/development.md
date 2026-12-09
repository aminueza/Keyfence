# Development

```bash
git clone git@github.com:aminueza/keyfence.git
cd keyfence
pip install -e '.[dev]'
```

keyfence needs Python 3.12 or newer (`requires-python` in `pyproject.toml`).

## Tests

```bash
pytest                            # unit tests
bash tests/integration_test.sh    # end-to-end against a real mitmproxy
```

`pytest` always measures coverage (`addopts` in `pyproject.toml`) and fails
below 90%. The
integration script starts an echo server, a WebSocket echo server and a
real `mitmdump` with the keyfence addon, then checks redact, placeholder,
streaming, block, WebSocket frames, `keyfence exec` and
`keyfence selftest` in every mode end to end.

The fake keys that secret scanners, including GitHub push protection, flag
are assembled at runtime in `tests/fakes.py`. The other fake keys are
literals in the tests that use them, `tests/integration_test.sh` included.

### Checking a leak from inside `keyfence exec`

`keyfence exec` sets the proxy and CA variables for the child and runs it
with `subprocess.call`, so the child's stdout is never touched
(`keyfence/runner.py`). A shell, and a person at the terminal, see
everything the child printed, in clear, a leaked value included. The
response side is the same: the addon scans the request body and the frames
a client sends, and its response hooks only put placeholders back
(`keyfence/addon.py`, `keyfence/streaming.py`). A secret in a response body
passes unchanged.

The blind spot belongs to the model. The output an agent read is not the
terminal: it reaches the provider inside the next request, and that request
is a request, so keyfence scans it and rewrites it. In `redact` mode the
model reads `[REDACTED:kind]` where the leak was; in `placeholder` mode,
`<<SECRET_...>>`. A probe that carries that marker literally is not a
finding, so it arrives unchanged and the model reads the same text in both
cases. Judging the output by eye, a model cannot tell a leaking run from a
clean one. That is what produced a false positive while the WebSocket frame
scanning was under development
([PR #69](https://github.com/aminueza/keyfence/pull/69)).

Decide in code instead:

- Build the value in the test client at run time, from fragments, so a
  real-shaped secret reaches the detector and nothing secret-shaped is
  committed. `tests/fakes.py` serves the opposite purpose: it keeps
  committed test keys out of secret scanners and push protection; the
  detector, doctor, runner and selftest tests import it.
- Assert on what the provider received. The listener the test starts is the
  only honest view: `tests/integration_test.sh` logs every body to
  `upstream_received.log` and echoes it back inside
  `{"upstream_received": ...}`, and each check greps that log or parses the
  echoed body in Python.
- Trust the exit status. The script runs under `set -euo pipefail` and
  exits on the first failed check, so the verdict sits in the exit code,
  which no redaction touches.

## Layout

| path | role |
|---|---|
| `keyfence/addon.py` | mitmproxy addon: request and WebSocket frame scanning, response restoration, audit log |
| `keyfence/audit.py` | the audit log's line boundary, UTF-8 reader and one-line JSON encoder |
| `keyfence/detectors.py` | vault, pattern and entropy detection, JSON key tracking |
| `keyfence/rules.py` | gitleaks TOML loader |
| `keyfence/rules/gitleaks.toml` | bundled ruleset (MIT, see `GITLEAKS-LICENSE`) |
| `keyfence/streaming.py` | placeholder restoration inside SSE streams |
| `keyfence/notice.py` | system prompt notice for changed requests |
| `keyfence/importer.py` | secret extraction from `.env`, credential files and the environment |
| `keyfence/runner.py` | `keyfence exec`: proxy lifecycle, child environment, local capture mode |
| `keyfence/selftest.py` | `keyfence selftest`: temporary home, local listener, one request per mode and the verdict |
| `keyfence/hooks.py` | agent hook: sensitive path rules and Claude Code settings.json install |
| `keyfence/pi.py` | pi extension: source template and install/remove |
| `keyfence/export.py` | audit log export as JSONL and OTLP/HTTP log records |
| `keyfence/vault.py` | salted hash store |
| `keyfence/shapes.py` | the separator set, the shape of a value that holds separators, and the search for stretches of text with a recorded shape |
| `keyfence/ignore.py` | `ignore_keys` and `ignore_values` matching, hashed with the vault salt |
| `keyfence/config.py` | YAML config |
| `keyfence/entry.py` | console script entry; serves `hook` without loading the rest |
| `keyfence/cli.py` | command line |

## Conventions

- No comments or docstrings in code. Rationale goes in the commit message.
  `tests/test_conventions.py` enforces it for `keyfence/` and `plugin/hooks/`;
  a bare `# noqa`, `# type: ignore` or `# pragma: no cover` is allowed.
- Every change ships with tests.
- Commit messages describe the problem and the fix in plain English.
- A user-visible change adds a file in `changelog.d/` and does not edit
  `CHANGELOG.md`. Two pull requests that add an entry to `CHANGELOG.md`
  change the same lines and conflict, and two files do not.

### Changelog entries

The file in `changelog.d/` holds the entry as it will stand in
`CHANGELOG.md`: a bullet that starts with `- `, with continuation lines
indented by two spaces. A file can hold more than one bullet. The name is
free and ends in `.md`. Start it with the number of the issue or of the
pull request, for example `323-vault-values-with-separators.md`, so that
two pull requests do not pick the same name.

```markdown
- One or two sentences that say what changed for the user and what
  happened before (issue #323).
```

```bash
python tools/changelog.py          # print the pending entries
python tools/changelog.py check    # name each file that is not valid
```

The pending entries are the entries under `Unreleased` in `CHANGELOG.md`,
then the entries of the files in file name order. `check` exits 1 when a
file is not valid: the file is empty, its first line does not start with
`- `, a later line is neither a new bullet nor indented by two spaces, a
line is a heading, or the last line has no newline. A file whose name does
not end in `.md` is not valid either, so no entry is left out without a
message. A hidden file such as `.gitkeep` is ignored.
`tests/test_changelog.py` runs the same check, so CI fails on such a file.

## CI

GitHub Actions runs the unit tests on Linux (Python 3.12 to 3.14), macOS and
Windows, the integration script on Linux and macOS, and builds the wheel to
check that the bundled rules ship in the package.

## Pinned build tools

The release build and the Docker image install only what two hashed
requirements files list, with `pip install --require-hashes`:

| file | used by | Python |
|---|---|---|
| `requirements-release.txt` | the `build` and `sbom` jobs of `release.yml`, the `package` job of `ci.yml` | 3.13 |
| `requirements-docker.txt` | the `Dockerfile` | 3.12 |

Both are compiled from the `.in` file next to them with pip-tools, on the
Python version in the table, so the markers and hashes match the job that
installs them:

```bash
pip-compile --allow-unsafe --generate-hashes --no-emit-index-url --strip-extras \
  --output-file=requirements-release.txt requirements-release.in
pip-compile --generate-hashes --no-emit-index-url --strip-extras --unsafe-package=tornado \
  --output-file=requirements-docker.txt requirements-docker.in
```

Compile `requirements-docker.txt` on Linux. On macOS, `pip-compile` replaces
`mitmproxy-linux` with `mitmproxy-macos`, and the image then fails to
install. A container does it from any machine:

```bash
docker run --rm --platform linux/amd64 -v "$PWD:/w" -w /w python:3.12-slim \
  sh -c "pip install pip-tools && pip-compile --generate-hashes --no-emit-index-url \
  --strip-extras --unsafe-package=tornado --output-file=requirements-docker.txt requirements-docker.in"
```

The image does not install tornado. mitmproxy requires it, but only `mitmweb`
and the console UI import it, and keyfence starts `mitmdump`. So
`--unsafe-package=tornado` leaves it out of `requirements-docker.txt`, the
`Dockerfile` installs the file with `--no-deps`, and `pip check` then fails the
build for any missing or broken requirement except tornado. This keeps the
tornado advisories GHSA-r4j5-9xpp-3985, GHSA-pcg2-g6cj-q92c,
GHSA-5cjw-f85j-cv6r and GHSA-pw9p-v7r6-gx4p out of the image while mitmproxy
does not allow tornado 6.6.

Dependabot proposes updates for both files, for the base image digest in the
`Dockerfile` and for the actions.

## Benchmark

```bash
python bench/run.py            # keyfence configurations, plus gitleaks if installed
python bench/run.py --json     # machine-readable
```

The corpus is generated from a fixed seed, so nothing secret-looking is
committed. Results are kept in `docs/benchmark.md`.

## Images

`docs/keyfence-flow.svg` is the source of the README diagram; render it
with resvg (`pip install resvg-py`) at 2x to `docs/keyfence-flow.png`.
`docs/keyfence-demo.gif` is rendered from the real `keyfence demo` output
by `tools/demo_gif.py` (needs Pillow and the macOS Menlo and Helvetica Neue
fonts):

```bash
python tools/demo_gif.py docs/keyfence-demo.gif
```

## Releasing

Releases are published to PyPI by the `Release` workflow through PyPI
trusted publishing, so no token is stored anywhere. One-time setup on PyPI:
add a pending publisher for project `keyfence` with owner `aminueza`,
repository `keyfence`, workflow `release.yml` and environment `pypi`, and
create the `pypi` environment in the GitHub repository settings.

To release:

1. Set `__version__` in `keyfence/__init__.py` to `X.Y.Z`, set `version`
   in `plugin/.claude-plugin/plugin.json` to the same `X.Y.Z` so the
   Claude Code marketplace picks up the new `guard.py`, and run
   `python tools/changelog.py release X.Y.Z`. The command renames the
   `Unreleased` section of `CHANGELOG.md` to `X.Y.Z (date)` with today's
   date, adds the entries of `changelog.d/` at the end of that section in
   file name order, and removes those files. `--date YYYY-MM-DD` gives
   another date. Commit `CHANGELOG.md` and the removed files with the two
   version changes.
2. Open a pull request with that commit and merge it. `main` accepts no
   direct push, so every change reaches it through a pull request. The
   merge gets its own CI run on `main`, which is the run the release
   checks.
3. Tag the merge commit and push the tag: `git fetch origin && git tag
   vX.Y.Z origin/main && git push origin vX.Y.Z`. Only a repository admin
   can create a `v*` tag, and the `pypi` environment waits for an approval
   before it publishes.
4. Right after, set `__version__` to the next dev version (`X.Y+1.0.dev0`),
   open a new `Unreleased` section in `CHANGELOG.md`, and merge that
   through a pull request too.

The workflow checks that the `ci.yml` push run on `main` passed for the
tagged commit and that the commit is on `main`,
builds the sdist and wheel from the hashed `requirements-release.txt` and
records their SHA-256, installs the wheel in a clean virtual environment in a
separate job to check that the tag matches the package version and to write
a CycloneDX SBOM, publishes to PyPI after checking that the files still match
the recorded SHA-256, and then creates the GitHub release for the
tag with a one-line summary of the `CHANGELOG.md` section of that version
as its body, linking to the section itself, and the sdist, the wheel and
`sbom.cdx.json` attached. A tag pushed on a commit whose suite fails will
not publish, and a tag whose version has no changelog section fails the
release step with the sections it did find, so the release never goes out
empty.

`python tools/release_notes.py vX.Y.Z` prints the same one-line body on
your machine, which is the quickest way to see what a tag will publish
before you push it; `--full` prints the whole section instead.

Between releases `main` carries a `.dev0` version, so `keyfence doctor`
tells a checkout of `main` apart from the build published on PyPI.
`tests/test_version.py` checks that a release version has its changelog
section, that a dev version has an `Unreleased` one, and that the plugin
manifest carries the last released version. `tests/test_changelog.py`
checks that a release version leaves no file in `changelog.d/`, so a
release that renamed the section by hand fails CI before the tag.

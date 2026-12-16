# Detection

Three checks run on every request body sent to a monitored host, and on
every text WebSocket frame the client sends to one.

## 1. Vault

Every token in the request is hashed with HMAC-SHA256 and a per-vault salt,
then compared with the hashes you registered through `keyfence import`,
`keyfence add-secret` or the `keyfence exec` environment snapshot. This
catches any exact value, whatever its format: database passwords, internal
tokens, anything.

A token ends at a separator: whitespace, a quote, a backtick, a backslash,
a control character or one of `,;{}()[]<>`. A registered value that holds a
separator, such as a passphrase with spaces or a generated password with
`;` or a quote in it, is never one token. For such a value the vault also
records its shape: the length of the value in UTF-8 bytes, the length of
the run of characters it starts with and the length of the run it ends
with. A run is a stretch of separators or a stretch of other characters.
The scan hashes a stretch of the text only when the stretch has a recorded
shape and stands between two edges. An edge is the start or the end of the
text, a separator, or one of `/:#@$+~*%=?&|`. A `-p` right after an edge,
and any of `.:=!?&` between an edge and the value, do not hide the value.
So the value is found in a sentence and at the end of one, after `-p` or
`NAME=`, between two commas and in a URL, and not inside a longer word.
The match is exact: the same words in another order or with other
separators are not the value. The finding covers the whole value, so a
JSON body is still valid after a value with a quote or a backslash is cut
out of it.

The shape is what keeps this cheap. Without it, every stretch of the right
length between two edges would cost one hash, about 18,000 for each
registered length in 1 MB of prose and code. With it, 20 such values add
about 3% to the scan of that body and 200 add about 11%. A body made only
of tokens of one to three characters costs more, because many stretches
then have the shape of a value that starts and ends with a short run: 200
values add about a third there.

A vault file written by an older version has no shapes. A value in it that
holds a separator is found only where it was found before, as a whole
quoted string or a whole JSON string, until you register it again with
`keyfence import` or `keyfence add-secret`. `keyfence exec` builds its
environment snapshot on every run, so it needs nothing.

The vault file (`~/.keyfence/vault.json`) holds the salt, the hashes and
these shapes, never a value. The shapes are one list that is not linked to
the hashes. They show a reader of the file three lengths of each value
that holds a separator, and nothing about a value that holds none. Values
shorter than 8 characters are refused because they would match ordinary
words.

`keyfence import` keeps a value when its name looks like a secret or when
the value has high entropy, so a hostname or an id can end up in the vault
and block every request that mentions it. List the name under
`ignore_keys` or the value under `ignore_values` in `config.yaml` and it is
neither registered nor reported; see
[configuration](configuration.md#ignore-lists).

### Canaries

`keyfence canary .env` appends a line such as `INTERNAL_API_TOKEN=<random>`
to the file and registers the value in the vault as a canary, together with
the file's path. The value is fake and useless, so it can only reach a
request if a tool read that file and sent its contents. When that happens
the finding has kind `canary`, the audit entry carries the file path under
`label`, and the proxy logs `CANARY tripped` with that path: on the
terminal for `keyfence run`, in `~/.keyfence/proxy.log` for
`keyfence exec`. The value is redacted or blocked like any other secret.

Use it to check what your agents actually read: plant one in each file that
should never reach a model and watch the audit log.

## 2. Patterns

Built-in rules cover OpenAI, Anthropic, AWS, GitHub, GitLab, Slack, Google,
Stripe, Twilio, SendGrid, npm, PyPI, Hugging Face, JWTs, PEM private keys,
`password=` style assignments and secrets in URL query strings. A query
parameter only has to hold a keyword, so `author` counts because it holds
`auth`. A value made only of lowercase words joined by hyphens or
underscores, such as a user or project name, is left alone whatever the
parameter is called; a value with a digit or a capital letter is checked.

On top of that, the bundled [gitleaks](https://github.com/gitleaks/gitleaks)
ruleset adds about 220 formats. Rules run only when one of their keywords
appears in the text. Rules with an entropy threshold apply it to the matched
secret. Rule-level allowlists from the gitleaks file are honoured. Rules with
a single capture group report that group as the secret, as gitleaks does.

In a JSON body, the detectors first decode the string values (turning
`\n` into newline, `\uXXXX` into the Unicode character, etc.), run every
detector over the decoded text, and map each finding back to the escaped
span it came from. This means rules see word boundaries at real newlines
and tabs, not at the escape sequences, and the reported value is the
decoded text (e.g., a PEM with real newlines). The request is still
rewritten at the original escaped coordinates so it stays valid JSON.
Unknown escape sequences such as `\m` or a bare `\u` are preserved as-is
in the decoded text so they act as token separators.

The built-in assignment rule matches names that hold `password`, `passwd`,
`secret`, `token`, `api_key` and similar, and also `SECRET_KEY`,
`SECRET_ACCESS_KEY`, `SECRET_KEY_BASE`, and `PASS` or `PWD` as a whole
part of the name (`MYSQL_PWD`, `SMTP_PASS`; not `ASKPASS`, and `PASS` only
after a separator, so a test runner's `PASS: name` line is not a secret).
The name can be quoted, as in `{"password": "..."}`, and then the value
must be quoted too. A `&` stays in the value unless what follows it looks
like the next parameter of a URL query (`&next=`, `&amp;`) or is another
`&`. The rule ignores placeholder values such as `changeme` or `${VAR}`,
values that start with a call (`hash_password(`, `$(openssl`, `env::var(`,
`self->get(`, `a?.split(`), paths, Terraform references (`var.`,
`aws_iam_access_key.deploy.secret`), reads of the environment or of
settings (`os.environ[`, `process.env.`, `settings.`), and values that are
already a redaction token, so a model repeating `TOKEN=[REDACTED]` is not
flagged again.

`generic-api-key` is disabled by default because it matches ordinary prose
and code. `scan.gitleaks_disabled` controls the list, and
`scan.gitleaks_rules` points to your own gitleaks-compatible TOML.

## 3. Entropy

Strings of 24 to 512 characters with Shannon entropy of at least 4.5 bits
per character and at least two character classes (upper, lower, digit) are
flagged. This catches random secrets with no known format.

Excluded from the entropy check:

- words, file paths, URLs, `data:` URIs and anything with non-ASCII
  characters
- file names: a token made of words joined by `-`, `_` or `.` that ends in a
  file extension, such as `Muse-Glimmer-30B-KQuant-Dynamic-Q4_K_XL.gguf` and
  `weights/model-00001-of-00002.safetensors`. The extension alone is not
  enough: a token that is one run of characters before the extension is
  still checked
- hex strings of 32, 40 or 64 characters (hashes and checksums)
- in a `NAME=value` token, the name: the value is checked on its own. The
  token is skipped when the name is not an identifier (a URL, a
  `--flag=`), or when the value holds another `=` or a `.` (code such as
  `a=b.c`)
- base64 that decodes to JSON (telemetry and event payloads)
- API object ids such as `toolu_…`, `msg_…`, `call_…`, `chatcmpl-…`
- when the body is JSON, values of keys that hold ids, hashes, signatures
  or binary data: `id`, `tool_use_id`, `signature`, `data`,
  `cache_control`, `sha256` and similar

A random-looking value that is not a secret, or a JSON key of your own
that holds such values, can be excluded with `ignore_values` and
`ignore_keys` in `config.yaml` instead of lowering the threshold for
everything.

## Merging

Findings from the three checks are merged. Values listed in
`scan.allowlist`, values listed in `ignore_values` and findings under a
JSON key listed in `ignore_keys` are dropped first, so an ignored value
can never shadow a longer secret it overlaps. Then, when two findings
overlap, the vault wins over patterns and patterns win over entropy.

## Audit log

Every request with findings appends one JSON line to
`~/.keyfence/audit.log`:

```json
{"ts": "2026-09-08T15:46:20-0300", "host": "api.anthropic.com",
 "path": "/v1/messages", "mode": "redact", "count": 2,
 "findings": [{"kind": "vault", "preview": "gh…89 (40 chars)", "key": "content"}]}
```

`preview` is the first and last two characters, and only for a value of 24
characters or more. Below that length it is a run of asterisks, one per
character, and the entry carries the kind and the length instead, because
four characters at each end of a short password is most of the password.
`key` is the JSON key the value was found under, which is how you trace a
false positive. At most 50 findings are listed per request; `count` is the
real total. When the ignore lists dropped findings from a request that still
had others, the entry carries `suppressed` with how many; a request whose
only findings were ignored is not logged. The log never contains a secret,
and never an ignored value either.

`keyfence scan` prints the same information for a text, file or stdin, and
`keyfence status` shows the last five requests grouped by kind.

## Directory mode

`keyfence scan -f <dir>` walks the directory recursively in sorted order,
scanning each file line by line; it never loads a whole file. The first
8 KiB of each file are checked for a NUL byte; files that contain one are
treated as binary and skipped silently. Anything that is not a regular file
(a FIFO, a socket) is reported on stderr as `skipped: <path> (not a regular
file)`. Files or subdirectories that cannot be read (permission errors,
etc.) are reported on stderr as `skipped: <path> (<reason>)` and the walk
continues. A symlinked directory is not followed, which keeps the walk
inside the tree you named and out of loops, and is reported the same way
as `skipped: <path> (symlinked directory)`. Every skipped path is counted
on stdout, next to the result (`No secrets detected (2 path(s) skipped,
see stderr).`), and a scan that found nothing but skipped something exits
1 rather than 0, because part of the tree was never read. If the directory
given itself cannot be read, one `error:` line is printed and the exit
code is 1.

Throughput is around 2 MiB/s on transcript-shaped text, so a `~/.claude`
that has seen months of Claude Code (hundreds of MB of transcripts) takes
minutes, not seconds. Scan one project directory when that is what you
need.

This is designed for Claude Code transcript directories:
`~/.claude/projects/<project>/<session>.jsonl`, `~/.claude/history.jsonl`,
and `~/.claude/paste-cache/`. Each `.jsonl` line is one complete message,
so a secret inside a message sits on that line and is scanned like typed
text.

Typical workflow:
1. `keyfence scan -f ~/.claude/projects/my-project` lists every leaked
   secret with file and line number, and whether it matches a registered
   secret (labelled `(registered secret)`).
2. Rotate the real secrets in your providers.
3. `claude purge` clears the project's transcript files and removes the
   corresponding lines from `history.jsonl`. `paste-cache/` is not
   affected by `claude purge`; its entries go away with the age-based
   cleanup after `cleanupPeriodDays` (30 by default), or you can delete
   the folder yourself.

Limitation: directory mode scans line by line, so it cannot detect a secret
that spans multiple lines (e.g., a PEM private key block in a plain text
file). The raw-text places a multi-line key most likely sits are exactly
the two this workflow points at: `paste-cache/` and the tool results
Claude Code spills to `projects/<project>/<session>/tool-results/`.
`keyfence scan -f <file>` reads the whole file and still catches
multi-line secrets there. `.jsonl` transcripts are not affected because
each message is a single line.

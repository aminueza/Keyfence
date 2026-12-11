# Changelog

## Unreleased

## 1.1.0 (2026-12-09)

- `audit_log` now resolves a relative path against the directory of the
  config file, like `scan.gitleaks_rules` does, instead of against the
  working directory; `~` still expands. A config that writes
  `audit_log: logs/audit.log` keeps its detections next to `config.yaml`
  wherever keyfence starts.
- The config loader now rejects an option it does not know instead of
  ignoring it: `mod: block` in `config.yaml` stops with an error naming
  the option, where before the mode stayed `redact` in silence. Unknown
  keys inside `scan` are rejected the same way.

## 1.0.0 (2026-12-08)

- A line that ends with a keyword and a colon or an equals sign, such as
  `if token:`, no longer gives the first word of the next line to the
  `generic-assignment` rule as a secret: the rule now stops at the end of the
  line (issue #293).
- A held placeholder prefix stays inside the chat completion choice it came from.
  With `n > 1` and one choice per chunk, both choices sat at position 0 of their
  own chunk and shared one hold, so the held text moved into the other choice; a
  choice now also releases its holds on its `finish_reason` chunk (issue #314).
- The system prompt notice takes its shape from the body and the request
  path instead of the host. Bedrock Converse gets a `{"text": ...}` block,
  Anthropic models on Vertex AI get `system` instead of
  `systemInstruction`, the OpenAI-compatible chat endpoints of Vertex AI and
  Gemini get a system message, and a Bedrock body for another model (Llama's
  `prompt`, for example) is left without a notice instead of getting a
  `system` field its schema does not have (issue #238).
- Common `.env` and config shapes of a secret that is not in the vault are
  redacted: `AWS_SECRET_ACCESS_KEY=`, `SECRET_KEY=`, `SECRET_KEY_BASE=`,
  `JWT_SECRET_KEY=`, `MYSQL_PWD=` and `SMTP_PASS=` lines, Django's
  `SECRET_KEY = '...'` (also with `(` or `)` in it), a quoted key with a
  quoted value such as `{"password": "..."}` for every name the rule
  knows, and a value with `&` in it. The entropy check also looks at the
  value of a `NAME=value` token, which it used to skip whole. Paths,
  Terraform references and reads of the environment or of settings are not
  flagged, and a value is ignored only when it starts with a call, not when
  it has a parenthesis anywhere (issue #233).
- A Gemini request that uses an explicit context cache (`cachedContent`) is
  left without the notice, because Gemini refuses a `systemInstruction` next to
  a cache (issue #296).
- `keyfence exec` no longer loses a SIGTERM or SIGHUP that arrives while
  Python runs a finalizer. The exception that the handler raised was
  dropped there, so keyfence went on and ran the command with the proxy
  up. It now checks for a received signal after the proxy start and
  before the command, and the proxy probe closes its response itself.
- A `logprobs` token that ends with what could be the start of a placeholder stays
  in its own chunk. keyfence held it and joined it to the next chunk's token, so
  the logprobs no longer matched the text; the text itself keeps its hold and a
  placeholder split across chunks is still restored there (issue #299).
- The Claude Code hook and the plugin also match the `PowerShell` tool, which
  Claude Code uses on Windows without Git Bash or with
  `CLAUDE_CODE_USE_POWERSHELL_TOOL`. Before, no PowerShell call reached the
  hook, so `Get-Content .env` ran unchecked. Running `keyfence install-hooks
  claude-code` again updates the matcher of an existing install, and `keyfence
  doctor` warns while it is out of date (issue #225).
- A registered secret that holds a space, a tab, a quote, a backslash or one
  of `,;{}()[]<>` is found in running text, after `-p` or `NAME=`, between
  two commas and in a URL, and is redacted whole, so a JSON body stays valid.
  The vault check hashes tokens and such a value is never one token, so it was
  found only as a whole quoted string or a whole JSON string. For such a value
  the vault file now records three lengths, in one list that is not linked to
  the hashes: the length of the value in bytes, and the lengths of the run of
  separators or of other characters that it starts with and that it ends
  with. The scan hashes a stretch of text only when it has such a shape and
  stands between two token edges, so 20 of these values add about 3% to the
  scan of a 1 MB body. A value that an older version registered gets its
  record when it is registered again, for example by `keyfence import`
  (issue #323).
- In `placeholder` mode, a `response.function_call_arguments.delta` frame on
  a WebSocket, or line of a JSON-lines response, gets its value escaped for
  the arguments JSON it is part of, as in a stream, so a secret with `"`,
  `\` or a newline no longer breaks the arguments the client puts together.
  The docs now say that a placeholder split across WebSocket frames is not
  restored (issue #240).
- In `placeholder` mode, a `<` at the end of a text item in an OpenAI
  Responses API stream stays in that item. keyfence held it in case a
  placeholder started there, and released holds only on Anthropic's
  `content_block_stop`, so the `<` moved into the next item (often a
  function call, whose arguments then were not valid JSON) and every event
  behind it waited. Holds are now kept per item and released by the
  `.done` events of the Responses API, and only a `.delta` event can start
  one, so a complete string ending in `<` (the instructions echoed in
  `response.created`, for example) no longer holds back the rest of the
  stream (issue #239).
- `doctor` names an exec-form hook by its arguments when its `command` is empty,
  so the message reads "calls hook claude-code" instead of "calls  hook
  claude-code" (issue #313).
- A held placeholder prefix stays inside the tool call it came from. When a
  server streams parallel tool calls one per chunk, every call sat at position
  0 of its own chunk and shared one hold, so the held text of one call moved
  into the arguments of another, and a placeholder split across two fragments
  of one call was not restored. A hold now follows the `index` of the list
  entry it is in, such as a tool call or a choice, instead of the position of
  that entry in its chunk, and falls back to the position when the `index` is
  missing or repeats in the same list. While text is held for one call, the
  output waits for the next fragment of that call or for the `finish_reason`
  chunk of its choice (issue #322).
- The Claude Code tool hook refuses a call when it crashes or passes its
  10 second timeout, instead of letting the call through: `install-hooks
  claude-code` and the plugin now give the `PreToolUse` entry
  `onFailure: block`, as the prompt hook already had, and running the
  install again adds it to an existing entry; `doctor` warns about an
  entry without it. A Bash command whose bracket classes expand to more
  than 50000 paths across all its words is refused right away, as one
  word past 10000 already was: 150 words at the per-word limit
  took the hook about 47 seconds, so Claude Code timed it out and ran the
  command (issue #226).
- `doctor` checks keyfence's own hook when it shares a Claude Code settings
  entry with another program's hook. It used to check the first hook with a
  command in that entry, so a missing keyfence executable could show as
  "installed", and another program's missing executable as a keyfence
  failure (issue #290).
- The release build installs its tools from the hashed
  `requirements-release.txt` with `--require-hashes` and builds without
  isolation, the jobs that publish to PyPI and to GitHub check that the files
  match the SHA-256 the build recorded, and each GitHub release carries a
  CycloneDX SBOM of the wheel and its dependencies. The Docker image starts
  from a base image pinned by digest and installs the hashed
  `requirements-docker.txt`; CI builds it. Dependabot now also proposes
  updates for both requirements files and the base image (issue #222).
- A custom rules file with a regex that Python compiles and then refuses, such as
  `a{4294967296}` or 600 nested groups, drops that rule instead of stopping
  keyfence: `re.error` came with `OverflowError` and `RecursionError`, and only
  the first was caught (issue #312).
- An audit entry whose request key or tool input key holds U+2028, U+2029 or
  U+0085 is now written as one ASCII JSON line, and every reader splits the
  log on `\n` only. Before, `export` dropped the entry, `status` hid it,
  `doctor` counted it twice, and OTLP advanced its cursor past it; a log
  written by an older version is still read correctly (issue #206).
- A gitleaks file with `[extend]` `useDefault = true` now loads the bundled rules
  and adds to them, instead of loading only its own rules and dropping the 220
  bundled ones; `disabledRules` drops bundled rules only, a custom rule with
  the id of a bundled one replaces it, and `[extend] path` stops with an error
  that names `scan.gitleaks_rules` instead of being ignored (issue #304).
- `keyfence exec` stops its proxy when SIGTERM or SIGHUP ends it, so the
  terminal closing, an SSH session dropping, `timeout(1)` or a cancelled CI
  job no longer leaves mitmdump running on the port. The proxy starts in its
  own session, so the signal reached keyfence alone and its cleanup never ran
  (issue #205). A SIGHUP or SIGTERM that is already ignored, as under `nohup`,
  stays ignored for keyfence and the command (issue #282).
- A request whose JSON body holds a lone surrogate escape, such as `\ud83d`
  from a truncated emoji, is redacted and sent when `notice` is on instead of
  being refused with a 403. The notice step rewrote the surrogate raw and
  `flow.request.set_text` could not encode it as UTF-8; it is now written back
  as the escape it arrived as, and the rest of the non-ASCII text stays
  readable (issue #237).
- A Claude Code hook in the exec form (`command` plus the arguments `hook
  claude-code`) counts as keyfence's only when its command is a `keyfence`
  executable, or when it has no command at all. Another program's hook with
  the same two arguments used to be taken over: `install-hooks claude-code`
  rewrote its command to keyfence's path, `--remove` deleted it, and
  `install-hooks --list` and `doctor` reported it as keyfence's hook. It is
  now left alone, and the install adds keyfence's own entry beside it;
  `--list` and `doctor` still report a hook with those arguments when its
  file name holds `keyfence`. A `keyfence.bat`, `keyfence.cmd` or
  `keyfence.com` launcher is a `keyfence` executable like `keyfence.exe`, in
  the shell form too, where the install used to leave such an entry and add
  a second one. An entry edited to call keyfence through a wrapper with
  another file name no longer counts as keyfence's, so `--remove` leaves it
  in place (issue #306).
- `install-hooks` refuses an unresolved automatic `keyfence` command before
  writing settings or an extension. Missing-script errors now name the Python
  script folders searched; pi's explicit `--command` override still works.
  This completes the failure handling for issue #173 after PR #200 added
  install-scheme discovery.
- `doctor` checks every settings entry that holds a keyfence hook, not only the
  first one, so a second entry with a broken command is reported instead of
  passing as installed and OK (issue #308).
- The hook folds case with `str.casefold()` instead of `str.lower()`, so a
  long s (U+017F) in a path no longer hides a secret file on macOS: APFS folds
  `.ſsh` to `.ssh`, so the path opened the real directory while the hook
  compared it with the long s (issue #230).
- The hook reads stdin as UTF-8 bytes instead of text, so a tool call holding
  non-ASCII characters is no longer refused on a Windows install whose ANSI code
  page cannot decode it. Covers `keyfence hook pi` and the plugin hook, which
  call `run_hook()` directly. Bytes that are not UTF-8 are still refused as
  unreadable (issue #185).
- `keyfence export --otlp` tracks its position by audit-log line instead of by
  timestamp, so two entries written in the same second are both sent. A log
  that was truncated or rotated is read again from the start, which can deliver
  some entries twice to the collector; losing a detection was the worse trade
  (issue #178).
- The hook refuses a secret-printing command when a global option comes
  before the subcommand, as in `kubectl -n prod get secret db -o yaml`,
  `aws --profile prod secretsmanager get-secret-value` or `op --account a
  read ...`. For kubectl it takes `secret`, `secrets` or `secret/<name>` as
  the resource argument, or a `secret/<name>` pair further along the
  command, and it looks for the output format within 500 characters of
  `kubectl`, `-o` before `get` included; it also treats `kyaml`, `template`,
  a quoted format such as `-o 'jsonpath=...'`, and `--template` without
  `-o` as printing the data. It reads at most 32 options between the command
  and its subcommand, and refuses a command past that, or a `kubectl get` of
  a secret or an `op item get` longer than 500 characters, since it cannot
  check them. Tying the resource to the argument after `get` keeps
  `kubectl get configmap secret -o yaml` and `kubectl get pods -l secret -o
  yaml` allowed (issue #224).
- `keyfence export --otlp` prints one `error: could not send to <url>: ...` line
  and exits 1 when the collector cannot be reached or answers an error status,
  instead of a traceback, and leaves the cursor untouched so the next run
  retries.
- `hosts` and `extra_hosts` in `config.yaml` must be lists now. A single string
  used to be split into one-character hosts, so no AI host matched and requests
  went out unscanned while `doctor` and `status` reported everything fine. A
  list holding an empty or non-string entry is rejected too (issue #175).
- A request body whose `Content-Encoding` mitmproxy cannot decode, such as
  `x-gzip` or a stacked `gzip, gzip`, is refused with a 403 in `redact`,
  `placeholder` and `block` mode instead of going out unscanned. `audit` mode
  logs a warning and forwards it unchanged (issue #236).
- The URL query detector stops at `"`, `'`, `}` and `]`, so a `?sig=` value at
  the end of a JSON string no longer swallows the closing quote. It used to
  delete the JSON that followed in compact bodies and refuse harmless requests
  with a 403 in spaced ones. A raw delimiter inside a value now cuts it there;
  such values should have been percent-encoded anyway (issue #174).
- `install-hooks`, `install-hooks --list` and `doctor` use
  `$CLAUDE_CONFIG_DIR/settings.json` for the global hook when that variable is
  set, the file Claude Code actually reads, instead of always writing
  `~/.claude/settings.json`. An empty value is treated as unset (issue #184).
- `keyfence`, `mitmdump` and `doctor` now also look in the interpreter's
  install-scheme scripts folder (Windows `<prefix>\Scripts` and the `--user`
  `%APPDATA%\Python\Python3XX\Scripts`, and `~/.local/bin` or its macOS
  equivalent on POSIX), not only beside `python.exe` and on `PATH`. Those
  layouts are common when the installer leaves the folder off `PATH`, and the
  hook used to be written with a bare `keyfence` that the agent could not
  start. If `install-hooks` wrote a bare `keyfence` before this fix, run it
  again to rewrite the hook command (issue #173).
- `keyfence exec` hands Ctrl+C to the command: keyfence defers the signal
  while the child runs, so a command that traps SIGINT finishes and its exit
  code is returned instead of a traceback with `-2`. mitmdump now starts in its
  own session (POSIX) or process group (Windows), so the same Ctrl+C no longer
  stops the proxy while the command is still running (issue #179). A SIGINT
  that is already ignored, as for `cmd &` in a script, stays ignored for the
  command (issue #282).

- `keyfence canary` leaves no orphan behind when it fails: a path it cannot
  read or write (missing directory, a directory, a read-only file) prints
  one `error:` line and exits 1 instead of a traceback, and a vault that
  cannot load or save leaves the file exactly as it was (issue #182).
- The Docker image's `proxy` entry point now passes `tcp_timeout` to mitmdump
  from `proxy_tcp_timeout`, like `keyfence exec` and `keyfence run` already
  did; long requests in a container no longer stop at mitmproxy's 600 s
  default.
- `keyfence install-hooks claude-code --remove` now removes only Keyfence-owned hooks from a shared hook entry. User-defined hooks, matchers and other entry fields survive when they share an entry with a Keyfence hook.
- `keyfence exec` now exits with `128 + N` (e.g. 143 for SIGTERM, 137 for
  SIGKILL) when a signal kills the command, as shells and CI systems report
  it, instead of `256 - N`. A positive exit code is unchanged.
- The config loader checks the type of each value. A config that is not
  a mapping, a `scan` that is not a mapping, or a wrong type for
  `notice`, `scan.patterns`, `scan.entropy`, `scan.gitleaks`, the entropy
  limits, `scan.allowlist`, `scan.gitleaks_rules`,
  `scan.gitleaks_disabled`, `intercept_all_hosts` or `audit_log` now
  stops with an error that names the key.
  Before, keyfence loaded such a config and used a wrong value, for
  example `notice: 'false'` turned the notice on, and
  `intercept_all_hosts: 'false'` intercepted every host while the config
  said otherwise. `audit_log` must now be a non-empty string path; a
  config that kept the default by writing `audit_log: false` or an empty
  string must now drop the key. A config that loaded a quoted boolean or
  number for one of these keys must now use the plain value.
- `scan.gitleaks_rules` now expands `~` and resolves a relative path against
  the directory of the config file, so `~/my-gitleaks.toml` in `config.yaml`
  loads instead of stopping every command with a `FileNotFoundError`
  traceback. A missing or invalid rules file stops with one `error:` line that
  names `scan.gitleaks_rules` and the path, and an empty value is rejected
  instead of silently falling back to the bundled rules (issue #216). So
  does a file that is valid TOML but has the wrong shape (a rule without
  an `id`, `rules` that is not a list of tables, or a `regex`,
  `secretGroup`, `entropy`, `keywords` or `allowlists` of the wrong type)
  or that is not UTF-8, and the line says what is wrong. A `secretGroup`
  past the groups of its regex is refused when the file loads; before, it
  loaded, and every request that matched the rule was then blocked with an
  internal error (issue #278).
- `scan.patterns` and `scan.gitleaks` are now independent, as the docs say:
  with `patterns: false, gitleaks: true` the bundled gitleaks rules still run,
  and with `gitleaks: false` the built-in patterns still do.
- `build-system` requires setuptools 77 or later. An older setuptools
  cannot read the PEP 639 `license` field in `pyproject.toml`, so a build
  with `--no-build-isolation` or a constraints file failed (issue #217).
- The hook expands a bracket range such as `.en[u-w]` as the shell does,
  so the range no longer hides `.env` or another secret file from the
  hook (issue #231). A word whose characters cannot spell any secret file
  name is neither expanded nor refused as too large, so a regex in `grep`
  or `sed` such as `s/[a-z][a-z][a-z]/X/` is allowed again (issue #276).
- The sdist no longer ships `tests/`. Those tests need files that only
  the repository has, so they failed on import. The sdist still carries
  `LICENSE` and the bundled gitleaks rules, and CI checks both
  (issue #220).
- `install-hooks` reads and writes `settings.json` as UTF-8 and accepts a
  file with a byte order mark. Before, it used the locale encoding, which
  corrupted non-ASCII text in the file on Windows (issue #228).
- The Docker image copies `LICENSE` before it builds the package, so the
  image ships the project license and setuptools no longer warns
  (issue #218).
- keyfence turns off mitmproxy's `stream_large_bodies` when the proxy
  starts. With that option in the mitmproxy `config.yaml`, a request body
  above the limit reached the provider unscanned (issue #232).
- keyfence requires mitmproxy 12.2.1 or later. Older versions ignore the
  `tcp_timeout` option, so `proxy_tcp_timeout` had no effect there
  (issue #215).
- The release workflow checks the CHANGELOG section of the tag before it
  builds the package, so a tag without a section no longer reaches PyPI
  (issue #219).
- `keyfence exec --record` checks that it can write the record file before
  it builds the env vault. A directory or a path that cannot be created
  now gives one `error:` line, and no env vault is left behind (issue #212).
- A request body with a byte that is not valid UTF-8 next to a token no
  longer makes the vault check fail, and a detector failure logs only the
  exception type. Before, the request was refused and the proxy log held
  the token in clear (issue #235).
- `keyfence import` skips a file that it cannot read, prints one `skip:`
  line for it, and imports the files after it. Before, the first unreadable
  file stopped the import with a traceback (issue #210).
- `keyfence exec --linger` returns the exit code of the command when Ctrl+C
  ends the linger, and it refuses a value that is not finite, is negative
  or is above 86400 seconds. Before, Ctrl+C printed a traceback and `inf`
  crashed (issue #213).
- `keyfence export --otlp` with `--all` or `--since` counts the audit log
  lines before the send. An entry written during the send is now sent by
  the next run instead of being skipped (issue #209).
- An empty or whitespace-only `KEYFENCE_HOME` or `KEYFENCE_CONFIG` counts
  as unset. Before, it resolved to the current directory, so the vault
  file was written into the project (issue #211).
- `keyfence import --from` also registers the password inside a connection
  URL such as `postgres://user:<password>@host/db` (issue #207).
- `keyfence import` reads a file the way a dotenv reader does. A secret
  that starts with `/`, a single-quoted value that starts with `$`, a value
  followed by an inline comment, and a file with a byte order mark now
  register the real value (issue #208).
- `install-hooks` takes over, repairs and removes only a hook that keyfence
  wrote. A hook of another tool whose command also ends in
  `hook claude-code` is kept, and `--list` no longer reports it as the
  keyfence hook (issue #227).
- The hook refuses more commands that print the environment: bare
  `declare` and `typeset` (only `-f` and `-F` stay allowed), `nice env`, a
  quoted `"env"`, and a here-string of a secret variable such as
  `cat <<< "$API_KEY"` (issue #229).
- The vault check splits a candidate on URL and delimiter characters, so a
  registered secret in a URL path, between colons, after `-p`, after
  `&token=` or next to `#`, `@`, `+`, `%`, `*`, `~` or `$` is found. A value
  after `=` or `:` that holds `;`, `,` or `(` is still found (issue #234).
- The release workflow accepts only the `ci.yml` push run on `main` for the
  tagged commit, and it refuses a tag on a commit that is not on `main`
  (issue #214).
- A placeholder split across WebSocket frames is restored. A realtime server
  sends small deltas, so a 21-character `<<SECRET_id>>` token often spans two
  or more frames, and the client got the pieces of the token instead of the
  value, which it then wrote into a file or a command. The frames of one
  connection now go through one restorer, the same one the SSE path uses, so
  a token cut at a frame boundary is released in the frame that completes it.
  A frame is cut rather than held back, so a frame that ends with the start of
  a placeholder and is the last one for that field loses those characters,
  and only the `.done` frame carries them (issue #240).
- A wildcard no longer names a secret file without naming it: `cat .en?`,
  `cat .e?v`, `cat creden*.json`, `cat id_*`, `cat .en[!a]`,
  `cat .en[[:alpha:]]`, `cat .en[]v]`, `cat prod.en?`, `cat *.en?` and
  `cat *d_rsa` are refused now. Each word of a command is read as a glob too,
  and a glob that can name one of the sensitive names is refused, with `[^`,
  POSIX classes, collating symbols, escaped range ends and a `]` first in a
  class read the way the shell reads them. A `*` counts when it stands for a
  short run inside one name, not for a whole extension, so `*.json`, `*.yaml`,
  `package*.json` and `ls src/c*` stay allowed. The `glob` and the `path` of a
  Grep call are read as globs even when they hold no `/` or `.`, so
  `credential?` and `kubeconfi?` are refused there (issue #277).
- A glob that names ordinary files as easily as it names a secret is left
  alone, so `ls .*`, `ls *.*`, `cat config.*` and `ls s*.py` stay allowed, and
  the pattern argument of `grep`, `rg` and `git grep` is not read as a path.
  A glob that the search command expands itself (`--include`, `-g`) is still
  read, quotes and backslashes inside a word do not hide a glob, and an
  escaped quote, a comment or a heredoc no longer hides a command.
- `keyfence exec` no longer kills the command with SIGKILL when it gets a
  SIGTERM or SIGHUP while the command runs. A signal sent to the whole
  process group is left to the command, which already got it, and a signal
  sent to keyfence alone is passed on to the command once. In both cases
  keyfence waits for the command to finish its cleanup, then stops the proxy,
  removes the env vault and exits with the command's own code (`128 + N` when
  the signal ended it). A signal that arrives before the command starts still
  stops keyfence at once (issue #281).
- A gcloud release track word no longer hides a secret command. `gcloud beta
  secrets versions access` and `gcloud alpha auth print-access-token` are
  refused now, as they are without the track word (issue #286).
- More command wrappers no longer hide a secret command: `env`, `timeout`,
  `doas`, `stdbuf` and `aws-vault exec` are accepted in front of the commands
  the hook watches, with the options those wrappers take and, for
  `aws-vault exec`, up to 16 words before its `--`. `op item get` is refused
  with `OP_FORMAT=json` in the command too, as it is with `--format json`
  (issue #287).
- Six rules of the Bash hook no longer scan a long command again from every
  command start, which could hold the hook past its 10 second timeout. They
  looked for a flag or a variable after a command word and read on to the end
  of the line, so the time grew with the square of the length: `"(echo " *
  32000` took 16 s and `"echo do " * 60000` took 75 s. Each one now reads each
  command on the line once, so those two take 0.11 s and 0.27 s (issue #291).
- A secret set through a subscript is caught: `app.config['SECRET_KEY'] =
  '...'`, `os.environ['DB_PASSWORD'] = '...'`, `ENV["API_TOKEN"] = "..."` and
  `settings["password"] = "..."` had a `]` between the name and the `=`, so a
  value the vault does not hold and that is too short for the entropy check
  passed. A subscript whose key is a variable, as in `sessions[token] =
  'authenticated'`, is still not flagged, because the name says nothing about
  the value (issue #294).
- Claude on Azure AI Foundry gets the notice. Its Messages API is at
  `https://<resource>.services.ai.azure.com/anthropic/v1/messages`, and a
  request that had no `system` field came back with the notice as a
  `{"role": "system", ...}` message, which that API does not accept, so the
  request failed only because keyfence had removed a secret from it. A
  request path that ends in `/v1/messages` or `/v1/messages/count_tokens` is
  now read as an Anthropic body on any host, and the notice goes in the
  top-level `system`. The OpenAI-compatible endpoints of the same host still
  get a system message (issue #297).
- A bracket class that stays under the path count is refused when the expanded paths would copy more than a million characters, counted from the expanded length and across every word in the command, so one huge class followed by a long literal cannot spend seconds and hundreds of megabytes inside the guard.
- The vault check also offers the pieces around a `|`, so a registered secret
  next to a pipe with no space, as in `echo <secret>|base64` or
  `pw=<secret>|grep x`, is found and redacted.
- The hook refuses five more ways to reach a secret. The `path` and the
  `glob` of a Grep call are read like a word of a Bash command, so `.env*`,
  `.env?`, `{.env,.env.local}` and `.en[v]` are refused like `.env`. The
  `.ssh` and `.gnupg` directories are refused as a whole, with or without
  a trailing slash, so `grep -r . ~/.ssh` and `tar czf - ~/.ssh` no longer
  pass; `ls ~/.ssh` and `mkdir -p ~/.ssh` are refused too. `gh auth status
  -t`, the short form of `--show-token`, is refused. `/proc/<pid>/environ`
  is refused for any process, `/proc/$$/environ`,
  `/proc/thread-self/environ` and `/proc/*/environ` included, not only for
  `self` and a number. `env` followed only by options and `NAME=value`
  settings, and `printenv` followed only by options, are refused, as in
  `env -0`, `env -u HOME`, `env FOO=1` and `printenv -0`; `env -u HOME
  make` and `printenv -0 HOME` stay allowed. The hook reads up to 32
  options and settings there and refuses a longer run. A long run of
  spaces after `env` no longer slows the hook: 100 KB of them took 33
  seconds.
- The Docker image installs tornado 6.5.10, cryptography 50.0.2 and
  pyOpenSSL 26.4.0, which close the security advisories that these three
  packages had in the versions of the earlier image.
- A command wrapper is read with its end-of-options word and with a path in
  front of it, so `env -- gh auth token`, `env --split-string="gh auth token"`,
  `timeout 5 -- gh auth token`, `timeout -- 5 gh auth token`,
  `doas -- gh auth token`, `stdbuf -oL -- gh auth token`,
  `/usr/bin/env gh auth token`, `/usr/bin/sudo gh auth token` and
  `/bin/sh -c "gh auth token"` are refused now, as the same command without
  `--` or without the path already was (issue #346). The path is read in front
  of the first wrapper word, so `sudo /usr/bin/env gh auth token` still
  passes.
- A quoted argument of `echo` and `printf`, and the quoted script of `sed`
  and `awk`, is no longer read as a glob that names a secret file:
  `sed -i "s/.e*//" f`, `echo '*.k*' >> .gitignore`,
  `printf '%s\n' '.e*' > patterns.txt` and `awk '/id_*/' log.txt` are allowed
  again. That holds only on a line that cannot hand the text back to a shell:
  every other command on it is `cd`, `true`, `false` or `:`, or runs through
  `sudo`, `nice`, `nohup` or `time` into one of these commands, there is no
  `$` outside single quotes and no backtick, and the `sed` and `awk` scripts
  cannot run a command or load a file. The strings inside an `awk` word with
  `system`, `|` or `@` are now read as commands, so
  `awk 'BEGIN{system("cat .e*")}'` is refused (issue #350).
- A `NAME=value` prefix no longer hides the command after it when its value
  holds a space inside quotes, `${ }`, `( )`, `$' '`, a `$( )` with up to
  two levels of parentheses, or after a backslash: `X="a b" gh auth token`,
  `MSG='hello world' doppler secrets`, `X=${Y:-a b} gh auth token`,
  `X=(a b) gh auth token` and `env X="a b"` are refused now. A redirect glued
  to the value is read too. A value that holds more than 16 of `{`, `${ }`,
  `( )`, a backtick, a redirect, a `$` keyfence cannot read or an escaped
  `;&|()<>` is refused with its own reason. A long line of assignments is
  decided quickly again: `;X=a` repeated 20000 times took 33 s before
  (issue #351).
- A command that repeats a wrapper and its option, such as `sudo -n` 4000
  times, is decided in a fraction of a second. Before, the time doubled with
  each repeat: 20 of them took 3 s, and `"sudo -n sudo -n ls; " * 64` ran
  for minutes. The option of a `sudo`, `xargs`, `nohup`, `time`, `nice` or
  `exec` could read the next word as its value or as the next wrapper, and
  both readings led to the same place. Now a word that the next wrapper
  reads in the same way is read only as that wrapper, and a value that ends
  in `;`, `&`, `|`, `(`, a backtick, `{`, `then`, `do` or `else` continues
  the chain only with another option, because the command after it is read
  from that separator. For the same reason, the chain of those six wrappers
  stops at the end of a line unless an option follows. The same commands are refused as before, and
  ordinary scripts of many lines stay allowed (issue #352).
- The value of a `NAME=value` word is read as a glob. Bash does not expand
  a glob in an assignment, so `x=.e*` keeps the text, and a later unquoted
  `$x` expands it to `.env`. `x=.e*; cat $x`, `x='.e*'; cat $x` and
  `export x=.e*; cat $x` are refused now, and `FOO=1 make` and
  `x=1; echo $x` stay allowed (issue #353).
- A glob in a quoted piece that `eval` runs again is read now, the way the
  double-quoted `$(` case already was: `eval echo '$(cat .e*)'` and
  `eval "cat \".e*\""` are refused. The words after `sh -c` and `bash -c` are
  read as a command line too, so `bash -c 'cat id_*'`, `sh -c 'cat id_r*'`
  and `bash -c 'cat .npmr?'` are refused. The text of a `sed` `e` command is
  read as a command line too, so `sed '1e cat id_*' f` is refused. `eval
  "$(ssh-agent -s)"`, `eval echo hello` and `sed 's/x/y/' f` stay allowed
  (issue #354).
- A Bash command with many empty lines no longer holds the hook past its
  10 second timeout. The rules that look for a secret command or an
  environment dump read the blanks after a command start across line breaks,
  from every line, so the time grew with the square of the number of lines:
  4000 empty lines took 9 s, and 4000 lines with one space took 18 s. The
  blanks after a command start now stay on its line, and the next line is
  still read from its own start, so both take under 0.05 s (issue #355).
- A secret file whose name is split by quotes, a backslash or a `$'...'`
  escape is refused, so `cat '.e'nv`, `cat .e\nv`, `cat $'\056env'` and
  `cat $'\x2eenv'` no longer open `.env`. A `$'...'` piece ends at its
  first NUL, as in bash, so `cat $'.env\0x'` is refused too. A quoted example file, `echo $'a\tb'`
  and `printf '%s\n' x` stay allowed (issue #356).
- A glob attached to a short option is read now, as a glob in a word of its
  own already was: `sed -e'e cat .e*' f`, `sed -e's/.e*//' f` and
  `awk -f.e* x` are refused. `ls -la`, `rm -rf build/*` and
  `tar -czf out.tgz src` stay allowed. Text in the value of a short option is
  read as a glob too, so `git log -S'id_*'` is refused (issue #357).
- A redirect in front of the command no longer hides it: `2>&1 gh auth
  token`, `>/dev/null doppler secrets`, `{fd}>log gh auth token` and
  `sudo 2>&1 -u root gh auth token` are refused now. The redirect word is
  one more command prefix, read between two prefixes and inside the option
  list of `env`, `timeout`, `doas` and `stdbuf`. An option of a redirect
  prefix no longer swallows the next redirect as its argument, so
  `>a -b >a gh auth token` is read to the end. A redirect target holding
  more than 16 of `{`, `${ }`, `( )`, a backtick, a redirect, a `$` or an
  escaped `;&|()<>` is refused with a reason instead of passing unread.
  The `&` of `&>` and `&>>` is no longer read as a command separator, so
  `ls &>/dev/null env` stays allowed.
  A redirect target that holds a backtick, a bare `{`, an escaped
  operator or a `then`, `do` or `else` word is not read as a prefix, and
  a redirect word read as a prefix is never also read as the value of a
  wrapper option, so a long
  run of redirects is decided in linear time. The `|` of `>|` is no
  longer read as a pipe. `>&env`, `>&gh auth token` and `>|env` are
  allowed now: bash writes to a file named by the word and runs nothing. The guard keeps to regex
  features of Python 3.9 (issue #358).
- A command whose first word is an expansion no longer hides the command
  behind it: `$EMPTY gh auth token`, `${EMPTY} doppler secrets`,
  `$(true) gh auth token`, `${EMPTY}gh auth token`, `"$G" auth token`,
  `` `echo gh` auth token ``, `$EMPTY /usr/bin/gh auth token` and
  `G=gh; $G auth token` are refused now. Two expansions run together read
  as one word, so `${E}${E} gh auth token` and `$E sudo $E gh auth token`
  are refused too. A `NAME=value` word in the same command says what its
  expansion is, so `D=doppler; $D secrets` and
  `O=op; $O read -n op://v/i/f` are refused. A wrapper that carries
  options behind an expansion, `$E sudo -u root gh auth token`, is not
  read yet. `$EDITOR notes.md`, `$PYTHON -m pytest`, `$KUBECTL get pods`,
  `$CLI read`, `$EDITOR secrets` and `$GIT config user.email` still pass,
  and so does a command that prints no secret value behind the expansion:
  `$EMPTY doppler secrets --only-names` and `$EMPTY gh auth status`
  (issue #359).
- The Bash hook no longer holds a long line of command prefixes past its
  10 second timeout, which refused the call because the guard could not
  finish. The hook now reads the chain of prefixes after each command start
  once, forward, and tries each rule only where a chain can end, instead of
  reading the rest of the line again from every command start. A command of
  1000 characters or fewer is still read the old way. A 16 KB line
  of `X={ ` with `; gh auth token` at its end is refused in under 0.05 s, and a
  100 KB line of prefixes is decided in under 0.5 s. Every decision is the
  same as before (issue #360).
- A `NAME=value` prefix no longer hides the command after it when its value
  holds a quoted string inside a `$( )`, a `$( )` inside double quotes or a
  parenthesis inside a `$( )`. Those values ended early before, so
  `X="$(echo "a b")" gh auth token`, `X=$(echo "a)b c") gh auth token` and
  `N=$(( (a+(b*2)) )) gh auth token` were allowed and are refused now, and
  the same values in front of `ls` stay allowed (issue #362).
- A backslash at the end of a line no longer hides a secret command or a
  secret file from the hook. Bash joins the two lines into one, so `gh \`
  with `auth token` on the next line runs `gh auth token`, and `cat .e\` with
  `nv` on the next line opens `.env`, but the hook read the words as written
  and allowed both. A Bash command that holds a backslash-newline is now also
  read with its lines joined as bash joins them (not inside single quotes,
  `$'...'`, comments or a quoted heredoc body), once more line by line, once
  line by line with only quoted heredocs read as heredocs, and again on the
  text with Windows line ends turned into Unix ones. It is refused when any
  reading is refused, so every command that was refused before still is. A
  quoted heredoc body or a single-quoted text with a backslash-newline keeps
  the decision it had. A backslash before a Windows line end is read as a
  continuation, so `env\` at the end of a line with CRLF line ends is refused
  (issue #365).
- A backtick at the end of a line no longer hides a secret command from the
  hook when the call comes from the PowerShell tool: PowerShell joins such a
  line with the next one, so the hook read `gh ` and `auth token` as two words
  and allowed the command. It now reads the command with those joins removed
  as well, and refuses it when any reading refuses. A backtick-newline inside
  a single-quoted string is left as written, so `Write-Output 'cat .e` with
  `nv'` on the next line stays allowed; a string that opens on an earlier line
  is still refused (issue #368).
- `declare -p NAME` and `typeset -p NAME` print the value of a variable and
  are refused now, as the bare `declare -p` already was. `declare NAME` and
  `typeset NAME` with no option are refused too, because zsh prints the
  value for them. A declaration with other options, such as `declare -a arr`
  or `declare -x X`, stays allowed, and so does `declare -f`. A function
  listing no longer hides a dump after it on the same line:
  `declare -f my_func; env` is refused (issue #381).
- A chain of wrappers where the word after an option of `sudo`, `xargs`,
  `nohup`, `time`, `nice` or `exec` has options of its own, such as
  `sudo -n env -u X` or `xargs -0 -n stdbuf -o L`, or is a `NAME=value` with
  `$( )`, such as `sudo -n X=$(a)`, is decided in a fraction of a second.
  Before, the time doubled with each repeat: 20 of them took about 15 s, so
  the hook ran past its 10 second timeout. The word could be read as the
  value of the option and as the next prefix, and both readings led to the
  same place. Now such a word is read only as the value when the value
  reading reaches every place the prefix reading reaches. The prefix reading
  stays where it reaches more, such as `env -S '...'`, `sh -c '...'` or a
  value with a space in it, and the word itself can still be the command.
  The same holds for `timeout`, `doas`, `stdbuf`, `command`, `builtin`,
  `eval`, `sh -c` and `aws-vault exec` after an option, and for the options
  after a redirect. Every decision is the same as before. The hook also
  compiles the pattern of a rule only when a command first needs that rule,
  so it starts no slower than before for a plain command such as `ls -la`
  (issue #389).
- The Docker image no longer installs tornado. mitmproxy requires it, but
  only `mitmweb` and the console UI import it, and the image starts
  `mitmdump`. This removes the tornado advisories GHSA-r4j5-9xpp-3985,
  GHSA-pcg2-g6cj-q92c, GHSA-5cjw-f85j-cv6r and GHSA-pw9p-v7r6-gx4p from the
  image while mitmproxy does not allow tornado 6.6. The build runs
  `pip check` and fails for any other missing or broken requirement.

## 0.11.1 (2026-11-24)

- On Windows, keyfence ran an executable from the current directory in
  place of the one on `PATH` (GHSA-crqf-qwrm-6rwf). `shutil.which` puts
  the current directory before `PATH` there, and `subprocess` with a bare
  name lets `CreateProcess` do the same. A `mitmdump`, `op`, `vault`,
  `doppler`, `aws`, `git` or `claude` planted in a cloned repository ran
  when you started keyfence in it, and `install-hooks` could write the
  path of a planted `keyfence` into the hook command. keyfence now looks
  up every external command in the absolute `PATH` entries only, skips
  relative entries such as `.`, and starts the command by its full path.
  `keyfence exec` refuses a command that is only in the current directory
  with exit code 127; give its path, such as `.\tool.exe`, to run it.
  If you ran `install-hooks` on Windows before this release, run it again
  so that the hook command points at the `keyfence` on `PATH`.

## 0.11.0 (2026-11-16)

- `keyfence install-hooks claude-code` and `keyfence doctor` reported
  the hook as installed in a `settings.json` that Claude Code does not
  apply. Claude Code ignores the whole file when one `PreToolUse` entry
  in it cannot be loaded, such as one whose `matcher` is not a string or
  whose command hook has no `command`. Both now run `claude doctor`:
  `install-hooks` stops before it writes when Claude Code reports the
  file, and `doctor` fails both Claude Code hook checks for it with the
  reason Claude Code gives. A malformed `UserPromptSubmit` entry or deny
  value does not count, because Claude Code drops only that entry. When
  `claude` is not on `PATH`, times out or prints something keyfence does
  not recognise, `doctor` warns that the hook is not confirmed and
  `install-hooks` says how to check, instead of printing `ok`. Running
  `claude doctor` writes `~/.claude.json`, files under `~/.claude` and a
  debug log under `~/.npm/_logs`.
- `keyfence doctor` showed the hook as not installed for a settings file
  it could not read, without saying why, and crashed with a
  `PermissionError` on one it had no permission to read. It now warns
  with the file and the reason.
- `keyfence install-hooks claude-code`, with or without `--remove`,
  crashed with an `AttributeError` on a `settings.json` whose `hooks` or
  `permissions` was not an object, or whose `PreToolUse`,
  `UserPromptSubmit` or `deny` was not a list. `--remove` also rewrote a
  `deny` object as the list of its keys when it removed the hook. It now
  stops with an error that names the key, before it writes anything. It
  stops the same way on a `PreToolUse` entry that is not an object, has
  no `hooks` list, or holds a hook that is not an object: Claude Code
  2.1.311 applies nothing in a file that holds one, so installing there
  would report a protection that is not in effect. Such an entry under
  `UserPromptSubmit` is left in place, because Claude Code ignores only
  that entry.
- `keyfence doctor` and `keyfence install-hooks --list` crashed with an
  `AttributeError` on the same files. They now read such a file the way
  they read one that is not valid JSON: `doctor` warns with the file and
  the key to fix, `--list` shows the hook as not installed, and
  `keyfence install-hooks claude-code` names the key too. A
  `PreToolUse` entry that Claude Code cannot load counts the same way,
  so a file keyfence installed into earlier no longer shows the hook as
  installed while Claude Code applies none of it.
- `keyfence install-hooks claude-code` installed `NotebookEdit` deny
  rules since 0.9.0, and Claude Code 2.1.311 never matches them: it
  checks a file path against `Read` and `Edit` rules only, and an `Edit`
  rule covers every tool that edits a file. It printed one "never
  matches · use Edit(...)" warning per rule at startup, 21 in all. The
  installer now adds `Edit` rules for the same patterns, carve-outs
  included, and removes the `NotebookEdit` rules that
  `keyfence-deny-rules.json` lists as its own, so running it again cleans
  up an existing install. A `NotebookEdit` rule the user wrote stays.
  `--remove --force` takes out the old rules too, and since it removes
  every keyfence-shaped rule, it now also removes hand-written `Edit`
  rules of the same shape. `--remove` without `--force` now lists every
  keyfence-shaped rule it leaves in place, also when the record exists
  but does not list it, so `NotebookEdit` rules left by an install whose
  record was lost still point to `--force`.
- `keyfence install-hooks claude-code --remove` stopped with a
  `TypeError` when the `deny` list in `settings.json` held an entry that
  is not a string (an object or a list). It now leaves that entry in
  place and removes keyfence's rules around it, with or without
  `--force`.

## 0.10.2 (2026-10-27)

- Seven bundled gitleaks rules stalled the synchronous request hook on
  keyword-dense text, the same class of defect as
  GCVE-110-PYPI-2026-018768, present in every release so far. The
  ruleset is generated for Go's RE2, which runs in linear time, and
  Python's backtracking engine does not. `okta-access-token`,
  `sumologic-access-id`, `cisco-meraki-api-key`, `cohere-api-token` and
  `privateai-api-token` open with the identifier class
  `[\w.-]{0,50}?` twice, so every position tried up to 51 × 51 prefix
  lengths: 16 KB of a repeated keyword took 2.5 to 5.3 s. The loader now
  drops that leading lazy prefix from every rule whose secret is a
  capture group (97 rules); it can match empty, so it only moved where
  the whole match starts, never the secret. The four rules whose secret
  is the whole match keep it. `curl-auth-header` and `curl-auth-user`
  scanned to the end of the line from every `curl` word, quadratic in
  the line: 3.8 s for 32 KB. They now try the first `curl` of a line and,
  when it fails, skip the later ones on that line, which cannot match
  where the first did not. The same 16 KB and 32 KB inputs now take
  5 to 10 ms. Checked against the previous patterns on 242,500 texts
  generated from the rules themselves, 200,000 curl command lines and
  the detection corpus: no finding changed. A new test runs every
  bundled rule on keyword-dense text with a one second budget, so a
  ruleset update that brings the shape back fails it.

## 0.10.1 (2026-10-26)

- Two detector regexes took quadratic time on text that a coding agent
  sends every day, and the request hook that runs them is synchronous, so
  one such line stalled the proxy on every turn until it left the context
  (GCVE-110-PYPI-2026-018768, reported by Vulnetix after a review of
  0.10.0). The generic assignment rule allowed `-` in the identifier it
  scanned before the keyword, and `-` is a word boundary, so a 16 KB run
  of `a-a-a-…` gave the engine a fresh start at every character and a
  scan to the end of the line from each: 5.8 s for 16 KB, 23 s for 32 KB.
  The identifier now stops at `-`; hyphenated names such as `MY-API-KEY=`
  and `x-api-key:` still match, because the keyword part of the rule
  already accepts the hyphen. The URL query rule had the same shape, a
  character class before a keyword alternation and another after it, and
  backtracked once per keyword occurrence inside one parameter name; it
  now finds the keyword in a lookahead and consumes the name with a
  possessive quantifier, so a name is scanned once. Both scans are linear
  and the six worst inputs found take under 2 ms each.
- The `pem-private-key` rule had the same defect by a different route
  (issue #149, found while sweeping the built-in rules for the shape
  above): its body pattern walked to the end of the text for every
  `-----BEGIN` header that had no `-----END` after it, so 256 KB of
  repeated headers took 6.5 s. The rule is no longer a regex: a dedicated
  scan finds every `BEGIN` and `END` header in one pass and pairs them in
  Python, so each header is visited once and 128 KB takes under 1 ms.
  The spans are the ones the 0.10.0 pattern produced, checked against
  200,000 generated header sequences: a block runs from the first
  unterminated `BEGIN` to the `END` that closes it, with at least one
  character between them, and the finding takes precedence over an
  overlapping rule match that starts earlier, as it did while it was the
  first rule in the list. An intermediate version of this fix (issue
  #153, never released) stopped the body at the next `BEGIN` instead,
  which left a key that followed an unterminated header outside the
  finding and sent it unredacted. The timing tests use 128 KB inputs for
  the query and PEM cases, the smallest size at which the old patterns
  break the one second budget with a wide margin for the new ones, so
  each part of the fix fails its test if reverted.

- `keyfence install-hooks claude-code` now installs a second Claude Code
  hook, `UserPromptSubmit`, that scans every submitted prompt for secrets
  before the prompt reaches the model (issue #145). On a finding it blocks
  the prompt with a JSON reply on stdout (`decision: block`,
  `suppressOriginalPrompt: true`) and says the prompt was not sent and the
  text is still on disk in the transcript and prompt history, so the secret
  should be rotated. The finding is logged to the audit log in every mode,
  as the proxy does, with `host: claude-code:prompt`, an empty
  `path`, and findings with `kind`, `preview` (masked) and `key`, plus
  `label` for a canary; in `audit` mode the prompt itself goes through.
  The hook needs Claude Code v2.1.295+ for the
  `onFailure: block` field. The installed entries use exec form (`command`
  plus `args`), so Claude Code spawns keyfence directly with no shell on
  any platform: paths with spaces or Windows backslashes need no quoting
  and work under Git Bash and the PowerShell fallback alike, and re-running
  `install-hooks` repairs an entry left by an older keyfence whose
  command could not start. The hook reads its payload as UTF-8 whatever the
  locale codec is, so a prompt with emoji is not refused on Windows.
  `keyfence doctor` reports whether the prompt
  hook is installed, and `install-hooks --list` shows it under a prompt
  hook heading.
- The prompt check lives in a new module, `keyfence/prompt.py`, with the
  same vault and detectors as the proxy and audit entries in the same shape
  as the addon's, without importing it. `keyfence hook claude-code`
  dispatches on `hook_event_name`, so tool calls keep the fast path that
  loads neither yaml nor the config.
- `keyfence scan -f <dir>` now walks a directory recursively, scanning each
  file line by line; it never loads a whole file. Files are visited in
  sorted order for deterministic output. The first 8 KiB of each file are
  checked for a NUL byte; files that contain one are treated as binary and
  skipped silently. Anything that is not a regular file is reported on
  stderr as `skipped: <path> (not a regular file)`. Unreadable files and
  subdirectories are reported on stderr as `skipped: <path> (<reason>)` and
  the walk continues; a symlinked directory is not followed and is
  reported as `skipped: <path> (symlinked directory)`. Skipped paths are
  counted on stdout next to the result, and a scan that found nothing but
  skipped something exits 1, so a tree that was not fully read never
  looks clean (contributed by @felladrin, issue #144). Each finding prints
  `  - <file>:<line>: [kind] masked`, followed by ` in "key"` when the
  value sits under a JSON key; unlike single-file mode, directory mode
  prints no offset. Findings that match a registered secret are labelled
  `(registered secret)`. The
  ignore-list summary prints once at the end. Single-file, text and stdin
  modes keep their previous output; a missing or unreadable path, file or
  directory, now prints one `error:` line and exits 1 instead of raising a
  traceback.

- `docs/limitations.md` now names two cases keyfence does not cover. An
  agent can use a credential on disk without reading it (`ssh prod`,
  `aws s3 ls`, `git push`): the hook allows it and the secret never
  appears in a request to the model. A session that runs in the cloud,
  such as Claude Code on the web, sends its requests from a remote
  environment that the local proxy and hook never see.

## 0.10.0 (2026-10-06)

- `keyfence exec` and `keyfence run` now configure mitmproxy's `tcp_timeout`
  from a new `proxy_tcp_timeout` key in `~/.keyfence/config.yaml`, which
  defaults to 3600 seconds. mitmproxy closes a TCP connection across which
  no data has moved for longer than `tcp_timeout`, and its built-in default
  of 600 seconds silently kills long LLM requests: a model that takes more
  than ten minutes to produce the first token, or a non-streaming request
  whose reasoning sends nothing until it is done, sees the request fail from
  the client side with no sign in the audit log that the proxy was the one
  that dropped it. Both entry points
  now pass `--set tcp_timeout=<value>` to mitmdump, so the value in the
  config file is honoured by `keyfence exec` (which builds its own mitmdump
  command) and by `keyfence run` (which replaces the current process with
  mitmdump and previously started the proxy with no timeout override at
  all). The key is read like the other top-level keys and validated when the
  file is loaded: a value that is not an integer, or that is zero or
  negative, is an error that names the key and the offending value instead of
  falling back to the default, so a typo cannot quietly re-enable the
  600-second cutoff. `keyfence selftest` starts a proxy too, but its single
  request completes in seconds, so it keeps mitmproxy's own default and is
  unchanged. Review of the change widened who reports a bad config and who
  shows the timeout: a config file that fails to load now makes every
  command print one `error: <message>` line on stderr and exit 1 instead of
  a traceback, because `keyfence main` catches `ValueError` beside the
  existing `VaultError` handler, so `status`, `scan`, `import`, `export`,
  `doctor` and `selftest` report the same one-line error `exec` and `run`
  already did, and `keyfence status` prints the configured timeout in its
  summary (`TCP timeout:     3600 s`), so a session that drops long requests
  can be diagnosed by reading one command's output.

- `keyfence exec` puts `localhost`, `127.0.0.1` and `::1` in `NO_PROXY` and
  `no_proxy` for the command it starts: set when the variable is empty,
  appended without repeating an entry the exported list already holds, and
  each variable keeps its own entries when you exported both. Loopback
  requests therefore bypass the proxy by default instead of paying a hop
  through mitmdump that did nothing, because the default config does not
  put those hosts in `hosts` and `intercept_all_hosts` is off, so the
  addon never scanned them. This is what made a local model server show up
  in `ss -tnp` as a connection from `mitmdump` and hit long requests with
  the 600 s inactivity timeout of #135, and what made podman fail inside
  containers (with `--http-proxy=false` as the way out, now written down
  in `docs/limitations.md`). The entries are left out when the config asks
  to scan the loopback: `intercept_all_hosts` on, or a `hosts` pattern
  that matches a loopback name the way the addon would (`127.0.0.1`,
  `127.0.0.*`) or that merely mentions one as a suffix (`api.localhost`,
  `*.localhost`, where `NO_PROXY=localhost` would bypass the match), so a
  config that asks to scan loopback still gets loopback scanned and
  nothing silently skips it: `keyfence selftest` relies on the first,
  adding `127.0.0.1` to `hosts`, and scanning a local service stays an
  explicit choice. `keyfence doctor` now warns when the shell has a proxy
  set but `NO_PROXY` leaves out the loopback entries, naming the export
  that adds them, for the manual `keyfence run` setup where exec does not
  fill them in for you.

## 0.9.0 (2026-09-29)

- A URL in a command is no longer read as a local path, so
  `curl https://x.com/secrets.json`, `curl https://x.com/.env` and
  `wget http://host/id_rsa` are allowed. The word splitter breaks on `:`, so
  what used to reach the sensitive-name check was the remainder
  `//x.com/secrets.json`, whose basename matches the `secrets.*` rule, even
  though nothing on this machine is named that and the command only fetches
  it. The guard now finds the spans in the raw command that carry a scheme
  and drops those exact characters before the words are split, so the split
  never sees them. Only the schemes that fetch something remote are masked,
  `http`, `https`, `ftp`, `ftps`, `ws` and `wss`, matched without regard to
  case; anything else falls through to the path check, because the mask
  that fixes a false positive must not become the way to read a key.
  `curl file:///root/.ssh/id_rsa` and `FILE:///root/.ssh/id_rsa` read a local
  file through the scheme, so they stay refused, and so does the next
  scheme nobody has heard of that turns out to read local files, which an
  allowlist refuses by default and a denylist would have allowed. A span runs
  from `scheme://` to the end of the shell word, which stops at whitespace
  and at the shell metacharacters, so a path typed after one is still
  decided: `curl https://x.com/a && cat .env` and
  `wget http://host/id_rsa;cat .env` stay refused. The scheme has to come
  from the raw text because the split erases it: `wget http://host/id_rsa`
  and `cat http //root/.ssh/id_rsa` come out of the splitter with the same
  words in the same order, and a rule that recovered the scheme from the
  previous word would let the second one through, which is one line of
  command away from someone's private key. A word that starts with `//` is
  a filesystem path and nothing else, so `cat //evil.com/../.env`,
  `cat //host/.env` and `cat //my.dir/.env` stay refused, and so does
  `cat http //root/.ssh/id_rsa`, which carries no scheme at all.

- `keyfence install-hooks claude-code` now prints the Claude Code versions its
  deny rules need, next to the count of rules it wrote and also when the hook
  was already in place. `Read` deny rules cover `Edit` only from 2.1.208 and
  `Write` only from 2.1.228, so on older versions the declarative layer misses
  those two tools and only the Python hook refuses them. `--remove` does not
  print it. The two versions have one definition in `keyfence/cli.py` and a test
  checks `docs/setup.md` names the same two.
- `docs/configuration.md` now says that `hosts` and `extra_hosts` are
  read when the proxy starts, so under `keyfence exec` editing either takes
  effect on the next session and not during a running one. `keyfence run`
  intercepts every host, so the addon reloads a new entry without a restart.
  The behaviour shipped in 0.8.0 and the caveat was never written down.

- `certifi` is now declared in `pyproject.toml`. `keyfence/runner.py`
  imports it as the first source of system roots for the CA bundle, but
  it was only present because mitmproxy depends on it; on Windows the
  other fallbacks are unlikely to answer, so the bundle rested on a
  transitive dependency. The floor is `2026.1.4`, the first release of
  the current year, and not an older one: certifi is a trust store
  rather than an API, so an old release is an old set of roots, and a
  resolver free to pick one hands the child process a bundle that
  rejects perfectly good certificates, which reads as keyfence's fault
  rather than as a root that expired. `certifi.where()` has pointed at
  the bundled `cacert.pem` since 0.0.4, so the call was never the
  constraint; the roots were.

- The declarative deny rules installed by `keyfence install-hooks
  claude-code` now include `NotebookEdit` rules alongside the existing
  `Read` rules, covering `.env` files, private keys, credentials and other
  secret paths. Carve-outs for safe `.env` names (`.env.example`,
  `.env.sample`, `.env.template`, `.env.dist`) are added for both `Read`
  and `NotebookEdit`. A version note documents that `Read` deny rules only
  cover `Edit` on Claude Code 2.1.208+ and `Write` on 2.1.228+; on older
  versions those tools are not blocked by the declarative rules, though the
  Python hook still refuses them.

- A URL that contains a query parameter whose name matches a sensitive
  pattern is no longer refused. The unglob logic that strips `*` and `?`
  from words now skips words that start with `http://`, `https://`, or `//`
  (the latter covers the scheme-less remainder after word splitting), so
  `curl https://x.com/?credentials=1` and `curl 'https://x.com/?credentials=1'`
  are allowed while `cat .env*`, `rm .env*`, and `cat id_rsa*` are still
  refused. A test pins the URL case. A bracket glob is refused when the
  class expands to a secret name, and every character of every class in the
  word is tried, so `cat .[e]nv`, `cat .[ce]nv`, `cat .[abcde]nv`,
  `cat ~/.ssh/id_[r]sa` and `cat id_rs[a]` are all refused. Where a word
  carries more than one class, every combination of them is tried, because
  `cat .[e]n[v]` and `cat i[d]_rs[a]` each reach a secret name only once
  both classes are resolved at the same time. A class that expands to no
  sensitive name stays allowed: a character class inside a `sed` expression
  or a `grep` pattern is not a path, so `sed -i '' 's/[abc]/x/' file.txt`,
  `grep '[0-9]' data.csv` and `cat notes[1].md` still pass, because the
  expansion still has to match a sensitive name. The expansion is bounded at
  10000 candidates per word, because the combinations multiply: a word
  carrying six classes of ten characters is a million candidates, which took
  the hook about eighteen seconds to decide and would have run into the hook
  timeout. A word past that bound is refused outright rather than decided on
  a partial expansion, so the guard fails closed instead of quietly allowing
  a word it could not resolve.

- `cat [c]redentials` stays allowed, because a word with no `/`, `.` or `_`
  is never treated as a path. That predates this release and is the known
  limit of the word filter, recorded here so the bracket claim above is not
  read as complete.

- The private files keyfence writes are set private through the handle it
  already had open, not through the path. The audit log, the proxy log, the
  CA bundle, the vault and the file `keyfence exec --record` writes each went
  through `os.chmod(path, ...)`, which resolves the path a second time: a
  path swapped between the open and the chmod sent the mode change to
  whatever now answered that name, which is how a file holding secrets in
  clear text ends up with the mode of a file the caller never wrote. Each of
  the five now calls `os.fchmod(handle.fileno(), ...)`, so the mode lands on
  the file the descriptor already refers to. Two of them, the bundle and the
  vault, chmod'd after closing the handle, so those calls moved inside the
  block that holds it, and the record file, whose `touch` opened and closed
  it, is now opened once and set private on that descriptor. The outcome is
  the same mode as before; what changed is that it can no longer land
  somewhere else.

- Placeholder restoration in buffered JSON bodies decides the escaping level
  from the key instead of the first character of the value, which is the rule
  the streamed path already follows. A secret containing newlines, restored
  into a value that merely starts with `{` or `[`, came back escaped one
  level too deep: prose under `content` that quotes an object, such as
  `{"content": "{\"example\": \"<<SECRET_1>>\"} explained above"}`, showed a
  literal `\n` where the newline was, because the leading brace read as "this
  string holds a nested JSON document". The key now decides that question, and
  the value's first character only breaks the tie inside `partial_json` and
  `arguments`, where both shapes genuinely occur, so a nested JSON document
  still gets the second level while prose keeps its real newlines.
- The last docstrings and comments under `tests/` are gone. The branch
  that introduced them ended with a commit called "Remove docstrings and
  comments per convention" and missed the three streaming tests, so they
  were an oversight rather than a deliberate exception. `test_blocker1_...`
  and `test_blocker3_...` were renamed because their docstrings carried
  information the names did not, `test_blocker2_...` was renamed only to
  drop the `blocker2` prefix, and `test_blocker3_...` was split into three
  named tests so that the case labels its comments carried live in the names.
  No behaviour changed.
- `keyfence_path()` is now defined in `keyfence.hooks` and re-exported by
  `keyfence.pi`, removing the duplicate implementation. The hook guard
  (`plugin/hooks/guard.py`) remains a byte-identical copy of `keyfence/hooks.py`
  and runs standalone without importing the package.

- The release gate waits for the CI run to finish instead of reading it once.
  A tag pushed while the `main` run for the release commit was still going
  read `conclusion: null`, which is not `success`, and the release failed
  with nothing wrong: the same suite went green a minute later. The
  `check-ci` job now polls the workflow runs for the tagged SHA every 20
  seconds until one of them reaches `status: completed`, and gives up after
  30 minutes, so a queued or running suite is left to finish while a red one
  still stops the release. The failure says which of the three things
  happened: no run was ever registered for the commit, a run was registered
  and never finished inside the window (`was still queued`, `was still
  in_progress`, with the run id), or a run finished on something other than
  `success` (`concluded with failure`, `concluded with cancelled`). Waiting
  before reporting a missing run is part of the fix, because the API can
  answer empty for a commit whose run has not been registered yet, which is
  the same race that failed the release.
  `tests/test_release_notes.py` pins the shape of the gate by parsing
  `.github/workflows/release.yml` the way the other release tests do: the
  read happens inside a loop that waits for `completed`, the three messages
  stay distinct, `success` is the only conclusion that passes, and the wait
  expires on a named `POLL_TIMEOUT_MS`.

- `.github/PULL_REQUEST_TEMPLATE.md` carries the four sections every merged
  pull request here already used — Problem, What changed, How to test and
  Verification — as prompts under each heading instead of a form, so a
  first-time contributor meets the convention instead of having it
  explained in review. Verification asks for the commit SHA, the date and
  the test counts from the run, because a body carrying those can be
  checked against the diff while a body without them cannot be told from
  a stale one. The code of conduct question and the review-turnaround
  question that #108 raised are deliberately left unanswered here; neither
  is the filer's to decide.

## 0.8.1 (2026-09-28)

- A path written with a trailing glob is refused again. `cat .env*` is how
  an agent asks for `.env` and `.env.local` in one command, and the hook
  let it through: matching splits the command into words and hands each to
  `is_sensitive`, which compares the word as literal text, so `.env*` is
  not `.env`, does not match `.env.*`, which wants a dot after `env`, and
  does not match `*.env`, which wants the name to end there. A word that
  carries `*` or `?` is now also tested with those characters removed, so
  `cat .env*`, `ls .env*`, `rm .env*`, `cat .env?` and `cat id_rsa*` are
  refused while `cat *.md` and `ls *.py` still pass. A glob that stands in
  for a character of the name itself, such as `credential?`, is not
  recovered by that and is still allowed.
- `keyfence hook --help` prints the usage for `hook` instead of
  `unknown agent: --help`. The fast path that serves the hook without
  loading the rest of the CLI read the first argument as the agent name,
  so the one subcommand a person is most likely to try by hand answered as
  if keyfence were broken. `-h` and `--help` now fall through to the
  parser that holds the text, and a hook call with a payload still takes
  the fast path, with argparse and the CLI left unimported.

## 0.8.0 (2026-09-28)

- Placeholder restoration in streamed and buffered responses now decides the
  escaping level from the event or field type, not from the first character
  of the value. This fixes three regressions:
  1. A visible text delta starting with `{` no longer gets an extra level of
     escaping (previously `_looks_like_json` misclassified it as nested JSON).
  2. Object keys in JSON bodies are now restored with the same escaping level
     as values (previously keys got no escaping, breaking JSON parsing when
     the secret contained control characters).
  3. The dead branch in `restore_json` where both `key in NESTED_JSON_FIELDS`
     and the `else` arm assigned `extra=1` is removed; the escaping level is
     now value-based (JSON-like values get double escaping, others get single).
  The Responses API's `response.function_call_arguments.delta` event is now
  recognized as carrying nested JSON and receives the nested escaping level.
- `keyfence exec` tunnels the hosts it does not monitor instead of
  intercepting every HTTPS connection the child made. It never passed
  `--allow-hosts` to mitmdump, so the proxy installed its own
  certificate for every host and decrypted all of them, and the
  `hosts` list only decided whether a finding was reported, never what
  was intercepted: a request to a host outside the list was decrypted
  for nothing, and the certificate the tool saw was not the one the
  host presented. With `intercept_all_hosts` false, which is the
  default, each monitored host is now passed as an allow entry and
  every other host is tunneled with the real certificate, so a session
  outside the list is not decrypted, and `--record` holds only the
  configured hosts. The cost is that `allow_hosts` is read when the
  proxy starts, so editing `hosts` takes effect on the next
  `keyfence exec` and not during the session. The addon still reloads
  its own list, so a host added mid-session is monitored but still
  tunneled, which is the one case where a secret can leave unseen;
  warning on it is left to a follow-up. Intercepting every host when a
  pattern is hard to convert was left out on purpose, because it would
  hide the same bug from a session that set `hosts` on purpose. A
  client that opens the tunnel by address with no SNI has no hostname
  for the list to match and is tunneled now, where it used to be
  decrypted. `keyfence run` and `keyfence selftest` are unchanged and
  keep intercepting every host.
- `keyfence selftest` reaches the listener through `CONNECT`, the way every
  client `keyfence exec` wires up does, instead of opening TLS straight at
  the proxy port with an absolute-form request line inside it. The old
  shape could pass while the tunnel a real tool uses was broken.
- `keyfence selftest` reads the CA variables of the session it runs in. Each
  of `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`,
  `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO` and `NODE_EXTRA_CA_CERTS` that is
  set has to be a file that holds the mitmproxy CA, and the TLS step fails
  with the name of the first one that is not, so a session whose variables
  point at a path that does not exist no longer comes out green. When
  `SSL_CERT_FILE` is set, the handshake is verified against the file it
  names rather than against the bundle keyfence writes, so the check tests
  the session and not only keyfence's own state.
- `keyfence selftest` now exercises TLS through the proxy. It used to send
  its request over plain HTTP and print `info  TLS: not exercised`, so it
  proved the addon scans and rewrites but never that a TLS client trusts the
  CA the way `keyfence exec` hands it out. It now starts an HTTPS listener
  with a self-signed certificate, sends the request with `HTTPSConnection`
  configured with the CA bundle (the system roots plus the mitmproxy CA, the
  way `keyfence exec` hands it to child processes), and asserts the handshake
  to the proxy succeeds with mitmproxy's minted certificate while the body is
  still redacted. The upstream leg (proxy to listener) uses `ssl_insecure`
  because the listener's certificate is self-signed and not in any trust
  store; the client-to-proxy leg verifies for real against the bundle. The
  TLS line changes from `info  TLS: not exercised` to an `ok` line naming
  the tunnel, the certificate and the file the handshake was verified
  against. A deliberately wrong CA bundle path makes the step fail with a
  message that names the path, proving the check is not vacuous. Issues #35 and #41 were
  both TLS-only failures that `keyfence doctor` reported as fine; this
  change catches that class of problem. There is no cost to the user: the
  selftest still runs in a temporary home with a throwaway secret and leaves
  your config, vault and audit log untouched.
- `keyfence doctor` checks that a keyfence proxy answers where
  `HTTPS_PROXY` points, instead of comparing that variable against
  8888. `keyfence exec` falls back to a free port when 8888 is busy but
  doctor compared against its own `-p`, which defaults to 8888, so
  every session that took the fallback was warned about its own proxy
  variable, and with two sessions running the output contradicted
  itself two lines apart: the proxy line confirmed the other session's
  keyfence on 8888 and the environment line warned about this one.
  Reading the port back out of `HTTPS_PROXY` would compare the variable
  against itself and never warn again, so doctor takes the host and
  the port from it and probes there, and the `proxy` line follows the
  same endpoint instead of reporting a different session's keyfence as
  this one's. This changes one case from ok to warn: a shell that
  exports `HTTPS_PROXY=http://127.0.0.1:8888` from a profile, with the
  CA variables set and no keyfence running, used to pass and now warns,
  because the variable names a proxy and nothing answers there.
- `keyfence run` checks the port before it prints the banner, and says
  in `--help` why it keeps 8888 while `keyfence exec` picks a free port.
  The banner printed the two `export` lines and then refused the port
  it had just announced. An explicit `-p` still fails with the same
  message on both commands: a port the user typed is a choice.
- Child processes get a CA bundle instead of the single mitmproxy
  certificate. `keyfence exec` pointed `SSL_CERT_FILE`,
  `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` and `GIT_SSL_CAINFO` at
  `~/.mitmproxy/mitmproxy-ca-cert.pem`, which holds one certificate, and
  those four replace the trust store rather than add to it, unlike
  `NODE_EXTRA_CA_CERTS`. A host reached directly, through a `NO_PROXY` the
  user set, had its perfectly good public certificate rejected by curl,
  Python, requests and git. Those four now point at
  `~/.keyfence/ca-bundle.pem`, the system roots with the mitmproxy CA
  appended, and `NODE_EXTRA_CA_CERTS` keeps the single certificate. The
  roots come from `certifi` when it is importable, then from
  `ssl.get_default_verify_paths().cafile`, then from the usual Linux
  paths. The bundle is rewritten whenever its content would differ, so a
  changed mitmproxy CA or a rotated root is picked up on the next `exec`.
  With no system roots anywhere keyfence says which sources it looked at,
  writes no bundle and does not start the command, because a bundle with
  the mitmproxy CA alone is the bug this fixes. It is written with mode
  0644: it holds no secret, but a permissive umask must not make it
  world-writable. `keyfence doctor` and `keyfence selftest` name the
  bundle and the file the roots came from, and the shell environment check
  now wants them at the bundle rather than at the certificate.
- cargo can reach crates.io inside `keyfence exec`. It could not before,
  failing with "SSL certificate problem: unable to get local issuer
  certificate" even though `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
  `CURL_CA_BUNDLE` and `GIT_SSL_CAINFO` were all exported, because cargo
  reads none of them: it sets `CURLOPT_CAINFO` from `http.cainfo`, and
  libcurl only falls back to its own `CURL_CA_BUNDLE` default when no CA
  file was set, while `SSL_CERT_FILE` is read by the curl command line
  tool and never by libcurl. `CARGO_HTTP_CAINFO` now points at the CA
  bundle. It replaces the trust store rather than adding to it, so it
  joins the variables that take the bundle rather than the single
  certificate `NODE_EXTRA_CA_CERTS` gets. `AWS_CA_BUNDLE` was considered
  and left out: botocore reads it, but only as an override, and with it
  unset it already falls back to `REQUESTS_CA_BUNDLE`, which keyfence
  sets, so the AWS CLI did not have this bug.
- `install-hooks claude-code` no longer refuses a project's example env
  file. The `permissions.deny` block it writes covered `.env.example` with
  `Read(./.env.*)`, so Claude Code would not read it and would not let the
  agent create one either, failing with "File is covered by a Read deny
  rule". The hook already let the same file through on both the Read and
  the Bash path, so the two layers disagreed about whether an example env
  file is a secret and the stricter one won. An `allow` rule would not have
  fixed it: Claude Code evaluates deny, then ask, then allow, and no allow
  rule re-permits what a deny rule matches. The block now ends in one
  `Read(!.env.example)`-style carve-out per safe env name, taken from the
  list the hook already keeps, so the two layers read from one list.
  `.env`, `.env.local` and `.env.production` are still refused, at the
  project root and in a subdirectory. 17 rules become 21.
- `install-hooks claude-code` says what it wrote. The command touches
  three things: the `PreToolUse` hook entry, the `permissions.deny` block
  and the `keyfence-deny-rules.json` record that `--remove` reads back.
  The output named the hook and left the other two to be found by
  diffing the settings file afterwards. It now names all three, with the
  rule count and the full path of the record.

- The claude-code hook no longer refuses a command that mentions
  `mitmproxy-ca-cert.pem`. That is the certificate keyfence hands to every
  child process through `CA_ENV_VARS` and prints as "CA certificate" in
  `keyfence doctor`, so refusing it as a secret worked against keyfence
  itself. It is the only name added to the safe list, matched on the
  basename, so the entry still holds when `MITMPROXY_CONFDIR` moves the
  directory. `mitmproxy-ca.pem` stays refused: it holds the private key,
  which forges TLS for any host.
- The healthcheck only opened port 8888, so a container whose proxy came
  up without the addon reported itself healthy while every request went
  straight through. The check now asks the proxy for
  `http://keyfence.invalid/` and requires a keyfence answer, the same
  one `keyfence doctor` uses, so it fails for as long as the addon is
  not loaded.
- The image ran as root and installed whatever `mitmproxy` and `PyYAML`
  version the day of the build happened to be. It now runs as the
  unprivileged user `keyfence`, uid 1000, gid 1000, and pins both
  dependencies at build time. The versions `mitmproxy` itself depends
  on are still resolved by pip.
- A container that could not write its state directory started anyway
  and only failed later, when it first reached for the vault, or kept
  running while it wrote nothing to the audit log. It now takes the
  directory from `KEYFENCE_HOME` instead of assuming `/data`, checks on
  every start that it can write the directory, the vault and the audit
  log, and stops with the `sudo chown` that fixes it, rather than
  running as root to skip the question.
- The user of the image has no home directory. Every `keyfence`
  command that reached for `~/.mitmproxy` or `~/.claude` failed with a
  `PermissionError`, so `selftest`, `exec`, `doctor` and
  `install-hooks` all broke in there. The state directory is the home
  of that user now, and `MITMPROXY_CONFDIR` points at its `certs`
  subdirectory, so the container keeps one CA and it is the one already
  on the host.
- The audit log previews less of a secret. A preview was the first and last
  four characters of any value over ten characters, so a twelve-character
  password left eight of its twelve characters in a file any user on the
  machine could read. A preview is now two characters at each end of a value
  of 24 characters or more, and a shorter value is logged as its kind and its
  length alone.
- `audit.log` and `proxy.log` are created with mode 0600. Both were opened
  with the plain append mode, so they landed with the umask, 0644 on a
  default machine, while the vault next to them is 0600 and the `--record`
  file is created private. They are now created with `os.open` and
  `O_CREAT | O_APPEND` at 0600, so no other account on the machine can read
  them, and a log an older version left at 0644 is tightened on the next
  write. `keyfence exec` says on stderr when the mode cannot be set. The
  audit log drops the line instead, so a preview never lands in a file it
  cannot prove is private.
- A request signed with AWS SigV4 that carries a secret is blocked in
  `redact` and `placeholder` mode instead of rewritten. Bedrock requests
  made with AWS credentials are signed over the body, so any change keyfence
  made to it would have been rejected by AWS with a signature error that
  did not mention keyfence. keyfence now answers with its own 403 that
  names SigV4. Both the `Authorization: AWS4-...` header and presigned URLs
  with `X-Amz-Signature` count as signed; requests with a Bedrock API key
  are redacted as before.
- Pattern rules see a JSON escape as a separator. In a JSON body `\t` is
  two characters, so the `t` sat right before a secret that followed a
  tab, and a rule that needs a word boundary, such as the built-in
  `github-token`, missed it. The gitleaks twin still caught a GitHub token
  under another label; a rule that exists only as a built-in missed the
  value entirely. Rules now see such an escape as the separator it
  stands for, so the built-in label is the one reported.
- The system prompt notice matches the mode. It used to tell the model in
  every mode that tokens are restored on the way back, which is true only
  for `placeholder`; in `redact` the model wrote `[REDACTED:...]` into
  code and config files expecting the real value to appear. The `redact`
  notice now says the values are not restored and asks the model to
  reference them the way the project already does.
- Registering a secret while a `keyfence exec` session runs no longer
  blocks every request. On a machine without `~/.keyfence/vault.json`,
  `exec` hashed the environment with a salt it never saved, and the proxy
  then saved the vault with a different one. The next `add-secret`,
  `import` or `canary` reloaded the vault, the two salts could not be
  merged, and the proxy answered 403 to everything until it was
  restarted. `exec` now saves the vault before it hashes the environment,
  so both use the same salt.
- WebSocket frames sent to a monitored host are scanned. The addon only
  implemented `request`, `responseheaders` and `response`, and mitmproxy
  delivers frames through `websocket_message`, so once a connection had
  been upgraded every frame reached the provider unscanned. Several hosts
  on the default list offer a WebSocket API on the same host as their HTTP
  one, which made this a hole in front of a real path. Text frames from the
  client now go through the same detectors as a request body: `audit` logs
  them, `redact` and `placeholder` rewrite them, `block` drops the frame,
  and placeholders are restored in the frames that come back. Audit entries
  for a frame carry `"websocket": true`. Binary frames are still passed
  through, which `docs/limitations.md` now says, next to what each mode
  means on a WebSocket. The addon also turns mitmproxy's `websocket`
  option back on at startup, and says so in the log: with the option off,
  a 101 goes to the raw TCP layer and every frame passes unscanned, and a
  `websocket: false` in `~/.mitmproxy/config.yaml` beats the command line,
  so an argument could not close that hole.
- Secret names are matched word by word. The name test was a plain
  substring search, so `auth` fired on `GIT_AUTHOR_EMAIL`, `key` on
  `KEYBOARD_LAYOUT`, `pass` on `COMPASS_URL` and `api` on `CAPITAL_CITY`.
  `keyfence exec` reads the whole environment, so an author's email was
  registered in the vault and every request carrying `git log` output came
  out with `[REDACTED:vault]` in it. The name is now split on separators
  and camel case, and each segment has to be a secret word or a run of
  them, so `OPENAI_APIKEY`, `authToken` and `aws_secret_access_key` still
  match while `GIT_AUTHOR_EMAIL` does not. A segment that ends with
  `token`, `secret` or `password` counts on its own, so `ACCESSTOKEN`,
  `CLIENTSECRET`, `DBPASSWORD` and the `identitytoken` field of the docker
  config keep matching, and so does one that opens with those words and
  closes on a secret word, such as `SECRETACCESSKEY`. `key` is not in that
  list, so `MONKEY_ISLAND` stays out. The names a tool fixes and a
  developer cannot rename are words of their own: `PGPASSWORD`, `SSHPASS`,
  `PASSPHRASE` and `PASSCODE`.

What this costs: a short, low-entropy value under a name that glues an
  ordinary word onto `key` alone, such as `SSHKEY` or `SECKEY`, is no
  longer registered by name. Use a separator (`SSH_KEY`), camel case
  (`sshKey`) or `keyfence import --all`. The matcher now tries two
  splittings of each name (the standard camel-case split and one that keeps
  the trailing capital on an acronym), so the quadratic bound applies to
  both. Names that glue an ordinary word onto `pass`, `passwd` or `senha`
  (`DBPASS`, `SMTPPASS`, `ADMINPASS`, `DBPASSWD`, `KEYSTOREPASS`,
  `DBSENHA`) are recovered with a bounded exception list that keeps
  `COMPASS` and `BYPASS` out; `HTPASSWD` is also excepted because it names
  a file, not a secret.
- The Claude Code hook fails closed. An exception inside `decide()` used
  to exit 1, which Claude Code reads as no opinion, so the call went
  through with the guard half-alive. A hook that never started had the
  same effect: `keyfence hook claude-code` was written into settings.json
  as a bare command, so a keyfence that is not on PATH, as with `uv tool`
  or a project venv, was never found and every call passed unchecked.
  `run_hook` now wraps the decision in `try/except BaseException`, prints
  a reason naming the exception type, and exits 2 on anything,
  `SystemExit` and `KeyboardInterrupt` included. A new install writes the
  absolute path of the running keyfence into settings.json, and
  `keyfence doctor` reads the command out of each settings file and fails,
  naming the command, when its executable does not exist, is not
  executable, or is not on PATH.
  A hook that does not resolve now refuses the call instead of letting it
  through unguarded, so a rebuilt venv or a moved install needs
  `keyfence install-hooks claude-code` again to bake the new path, and a
  bug in the hook blocks calls instead of passing them. The entry is
  written only when no keyfence hook is present, so an install that
  already has one keeps the bare command and relies on the doctor check.
  The 10-second timeout Claude Code applies is still a way to fail open,
  and the hook cannot close it, since a call the hook never answers is
  allowed. Closing it needs a wrapper process or a timeout in the hook
  protocol. The plugin runs `guard.py` with `python3`, which a default
  Windows install does not have, and `plugin/README.md` now says so.
- Text in one Anthropic response no longer jumps between its content blocks.
  Restoring a placeholder the provider split across deltas means holding
  back a trailing `<` until it is clear whether the token continues or the
  model wrote a `<` of its own, and that character was filed under the JSON
  path of the string inside the event. In an Anthropic stream that path is
  `delta.text` for every text block, so two blocks shared it: a `<` held at
  the end of the first was taken out of it and put in front of the next.
  Nothing was written out while anything was held, so the rest of the
  response waited as well, a tool call included, until the next delta on
  that path or the end of the stream. Held text now carries the block's
  `index` next to the path, and a block's held text is released when its
  own `content_block_stop` arrives. OpenAI chunks already had the choice
  index in their path, so two choices were never affected.
  The cost is the mirror of the bug: a placeholder split across two
  content blocks is no longer restored. Holding across a block boundary is
  what let the first block's `<` travel to the second, so releasing at
  `content_block_stop` gives up the cross-block case to fix the
  within-block one. A provider that splits its own echoed placeholder
  exactly on a block boundary now leaves a raw `<<SECRET_...>>` in the
  first block and the tail in the second. No provider was found that does
  this, and the alternative is the bug this change fixes.
- Detection reads a request the way the model reads it. Every provider
  request is JSON, and the detectors ran on the raw body, where a quote
  arrives as `\"`, a newline as `\n` and an accented letter can arrive
  as `\u00e7`. Several detectors assume plain text, so
  `password: "Hunter2Hunter2x"` was missed, because the backslash ends
  the value group of `generic-assignment`; a vault secret holding a
  comma, brackets or a space was split by the tokenizer and only matched
  right after `=` or `:` without quotes, and a passphrase with spaces
  never matched; a non-ASCII vault secret was missed whenever the client
  serialised with `ensure_ascii`; and a builtin rule right after an
  escape lost its `\b` boundary, which is why a `ghp_` token after a tab
  was labelled `github-pat` by the gitleaks twin instead of
  `github-token`. Scanning now runs over the decoded string values and
  maps each finding back to the escaped span it came from, so requests
  are still rewritten where the secret really is and stay valid JSON.
  Placeholder mappings hold the decoded value and it is escaped again
  when a response or a websocket frame is rewritten, so a PEM sent as an
  ordinary JSON string
  comes back byte for byte, buffered or streamed, and a placeholder
  inside a field that carries JSON of its own (`partial_json`,
  `arguments`) is escaped one level more. A secret that was already
  nested that deep in the request keeps one level of escaping, since the
  body is decoded once, so a PEM sent inside `arguments` comes back with
  its newlines still written as `\n`. The `heroku-uuid-key` rule now
  measures its 20-character window across line breaks, because the
  newline it used to reach over is a real one on a decoded body. Decoding the body covers the word-boundary case
  above for every detector, so the pass that blanked escapes with spaces
  is gone. `docs/benchmark.md` is measured again on Python 3.13: the
  `code` context goes from 90% to 100% and pattern-only recall for a
  random password from 38% to 52%, with precision unchanged.
- A release note is one line. The workflow put the whole `CHANGELOG.md`
  section in the release body, which runs to 150 lines for a release like
  0.6.0 and reads as a wall of text on the releases page. The body is now
  the first two entries of the section, the number of changes left out and
  a link to the section itself, so the page skims and the detail stays in
  one place. `tools/release_notes.py --full` still prints the section.

- Every release gets its notes. The workflow published to PyPI and stopped
  there, so the tags carried no GitHub release at all and the releases page
  was a list of bare tags. It now creates the release for the tag with the
  `CHANGELOG.md` section of that version as the body and the sdist and
  wheel attached, after the upload to PyPI succeeds. A tag whose version
  has no section, or an empty one, fails the step instead of publishing an
  empty release. `tools/release_notes.py` prints the same body locally.
- The Tests section of `docs/development.md` says how to check a leak
  from inside `keyfence exec`. The blind spot is the model's, not the
  terminal's: `exec` sets the proxy and CA variables and runs the child
  with `subprocess.call`, so a person sees what the child printed in
  clear, and a secret in a response body is never touched. The output an
  agent read, though, reaches the provider inside the next request, and
  keyfence rewrites that request, so the model reads `[REDACTED:kind]`
  for a leaked value and for a printed marker alike.
  `tests/test_scan_scope.py` pins the claims the page rests on.
- The benchmark measures every sample as it reaches the proxy, inside a
  JSON request body. Only the tool result template was wrapped before, and
  it used the one assignment form that survives JSON escaping, so the
  published recall for quoted values was higher than what the proxy
  delivers. Plain samples are now the content of a `tool_result`, a third
  of them with `ensure_ascii`; the raw text is still measured, a new table
  shows recall by context with the raw number where it differs, and
  `--json` returns both views under `as_sent` and `raw`.
  `docs/benchmark.md` has the numbers for both views. The page is no
  longer one of its own prose samples, so
  regenerating it does not change the counts it publishes, and the output
  names the Python version, since the code samples come partly from its
  standard library.

## 0.7.0 (2026-09-24)

- The Claude Code plugin manifest carries the package version. It had
  stayed at 0.2.1 while `plugin/hooks/guard.py` gained the Bash path
  rules, the shell-prefix and catalogue rules and the refusal of
  unreadable input, so the marketplace never offered those to anyone who
  installed the plugin. A test now ties the manifest version to the last
  release, and the release steps say to bump it.
- Two `keyfence exec` sessions can run at once. Each session starts a
  proxy of its own, yet both defaulted to port 8888, so the second one
  died with `Port 8888 is already in use` although it had no reason to
  want that port. Without `-p`, `exec` now takes 8888 when it is free and
  otherwise a free port chosen by the OS, says which on stderr
  (`keyfence: port 8888 is busy, using 51234`) and hands that port to the
  command and the addon probe. An explicit `-p` that is busy still fails
  as before; `keyfence run` and `keyfence doctor` keep 8888, since that is
  the foreground proxy tools are pointed at by hand.
- `keyfence doctor` checks that the paths keyfence baked still work. The
  pi extension calls keyfence by the absolute path resolved when it was
  installed; when that path went away (a rebuilt venv, a file synced from
  another machine) every guarded pi call was refused, the refusal said to
  check `keyfence doctor`, and doctor said `ok` because it only looked
  for its marker in the file. Doctor now reads the baked path out of the
  extension and fails, naming the path, when it does not exist or is not
  executable; the `mitmdump` check does the same for an absolute path,
  which it used to print as `ok` without looking. `keyfence install-hooks
  pi --command PATH` bakes a path of your choice, or a bare `keyfence` to
  be looked up on `PATH` at each call, and the install output says what
  the extension calls. The guard-unavailable reason names
  `keyfence install-hooks pi` as the fix, next to `keyfence doctor`.
- `keyfence exec` hands the CA certificate to git as well, through
  `GIT_SSL_CAINFO`. Git reads none of the four variables that were set, so
  every HTTPS `git` command inside a session, and anything that shells out
  to git such as `uv tool install git+https://...`, failed with a
  certificate error. `keyfence doctor` now checks every CA variable
  `keyfence exec` sets, not only `NODE_EXTRA_CA_CERTS`, and names the
  missing ones.
- A secret right after a JSON escape no longer breaks the request. In a
  JSON body, `\t`, `\n` and the other escapes are two characters, and the
  tokenizer split only at the backslash, so a value following `\t` was
  seen as `t` plus the value: the vault never matched it, and the
  `[REDACTED:...]` or `<<SECRET_...>>` splice started one character into
  the escape, leaving `\[REDACTED:...]`, which the provider rejected with
  `400 invalid escape`. Escapes now separate tokens in JSON bodies, so a
  secret after a tab or a newline is found and replaced with the escape
  kept intact, and the proxy widens any replacement that would still cut
  an escape in half. If a rewrite would leave the body unparsable anyway,
  the request is refused with a 403 that says so, instead of being sent
  broken.
- CI and release workflows run `actions/checkout@v7`,
  `actions/setup-python@v7`, `actions/upload-artifact@v7` and
  `actions/download-artifact@v8`, the current majors built for Node 24,
  and pin the Linux jobs to `ubuntu-24.04` instead of `ubuntu-latest`,
  which GitHub moves to Ubuntu 26 in October 2026.
- The agent hook refuses a tool call it cannot read. Empty stdin,
  unparsable JSON or a JSON value that is not an object exited 0, which
  means "allowed", so a serialisation bug in an agent integration let
  every call through. They now exit 2 with a reason on stderr, the same
  path the pi extension and Claude Code already handle for a refusal. A
  valid object with a tool name the rules do not inspect still exits 0.
- Git for Windows reads the CA inside a `keyfence exec` session. Its
  default schannel backend ignores `GIT_SSL_CAINFO` unless
  `http.schannelUseSSLCAInfo` is set, so on Windows `keyfence exec` now
  sets that option for its session through `GIT_CONFIG_COUNT`,
  `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n`, appended after any entries
  already in the environment. `keyfence doctor` on Windows warns, with the
  `git config --global` command, when a shell points git at a proxy and
  the option is set neither in git's config nor in the environment.

## 0.6.0 (2026-09-24)

- `keyfence demo` tells the story in plain words and names no provider or
  agent: the request goes to a generic chat endpoint, each mode gets a
  one-line description, and the closing lines point at `keyfence import`,
  `keyfence exec -- <agent>` and `keyfence selftest`. On a terminal the
  secret values are red and the replacements green; `NO_COLOR` and a
  non-tty output keep it plain. The README animation is rendered from the
  new output.
- `keyfence install-hooks --list` prints the supported agents and, for
  each, whether the hook is installed globally and in the current project,
  with the file it looked at. `keyfence doctor` already knew, but it runs
  every other check too and its line does not name the file. `--list`
  takes no agent and refuses `--project`, `--remove` and `--force` with
  exit code 2; `install-hooks` with neither an agent nor `--list` is an
  error as well. The detection is the one `doctor` uses, factored out so
  the two cannot drift. The hook's contract is written down in
  `docs/agents.md`: the JSON object on stdin, the exit codes and why
  anything but 0 and 2 has to count as "guard unavailable", the tool names
  and input fields the rules read for Claude Code and for pi, what each
  integration provides, what the agent argument of `keyfence hook` is for,
  a shell and a Node example, and a checklist for wiring up another
  agent. Until now that was only visible by reading `hooks.py` and
  `pi.py`.
- `keyfence selftest` proves end to end that the proxy is protecting
  traffic. `keyfence doctor` checks the pieces one by one, so a proxy that
  starts and scans nothing passes every check. The new command starts a
  proxy the way `keyfence exec` does, on a free port, with a copy of your
  config and a throwaway vault in a temporary home (your config, vault and
  audit log are not touched, your configured mode is), sends one request
  carrying a throwaway secret through it to a listener it starts on
  127.0.0.1, never to a provider, and checks the outcome for the mode: a
  403 in `block`, `[REDACTED:vault]` at the listener in `redact`, a
  `<<SECRET_...>>` placeholder at the listener and the real value back in
  the response in `placeholder`, the value unchanged in `audit`, plus an
  audit entry in every mode and the CA at the path `keyfence exec` hands to
  child processes. It prints one line per step in the `doctor` style and
  exits 1 on the first step that fails, naming it: mitmdump missing, proxy
  not up, addon not answering the probe, config not applied, value reached
  the listener unchanged, placeholder not restored, no audit entry, each
  with the tail of the proxy log. The request is plain HTTP, so TLS
  interception and CA trust are not exercised; the output says so.
  `keyfence exec` and `selftest` now share one proxy start-up path in
  `runner.start_proxy`, and `keyfence doctor` points to `selftest` when
  nothing is wrong.
- `docs/setup.md` no longer says that `keyfence import --from` registers
  every value read. Since 0.5.0 the values go through the same
  secret-looking filter as file import, `--all` registers everything, and
  `--from` cannot be combined with file paths or `--env`.
- `ignore_keys` and `ignore_values` in `config.yaml` say "this one is not
  a secret". `keyfence import` registers a value when its name looks like
  a secret or when it has high entropy, so `DB_HOST=db.internal.example.com`
  landed in the vault and, in `block` mode, turned every request that
  mentioned the hostname into a 403; the only way out was editing
  `vault.json`, which holds hashes. A pair whose name matches
  `ignore_keys` (case-insensitive, `*` and `?` as in shell globs) is not
  registered by `import` from files, `--env` or `--from`, nor by the
  environment snapshot of `keyfence exec`, even with `--all`, and a
  finding under that JSON key is dropped at detection time. A value in
  `ignore_values` is never registered and never reported by any check:
  vault, patterns, gitleaks rules, URL query or entropy. The values are
  written in clear in the config file, but keyfence hashes them with the
  vault salt when it reads the file and compares hashes from then on, so
  they never reach `vault.json`, the audit log or the console. Ignored
  findings are dropped before overlapping findings are merged, so an
  ignored value cannot shadow a longer secret it sits inside. A running
  proxy picks up changes to either list without a restart. `keyfence
  status` shows the size of each list, `keyfence scan` says how many
  findings it dropped, and an audit entry carries `suppressed: n` when a
  request had other findings besides the ignored ones. A list that is
  not a list of non-empty strings is a config error.
- `keyfence exec --record` says when the flows file will hold secrets in
  clear text, and SECURITY.md lists every file keyfence writes. "What
  keyfence sees and stores" named `vault.json`, `audit.log`, `env/` and
  `~/.mitmproxy/` and stressed that values are never written, but left
  out `~/.keyfence/proxy.log` and the `--record` flows file. Measured on
  a real mitmdump, the flows file holds every request as it left
  keyfence, headers included: in `redact` and `placeholder` mode the
  secrets are already replaced, in `audit` mode they are in clear text,
  and in `block` mode the blocked request is stored as the command sent
  it, so in clear text too. Responses are streamed through and not kept
  unless keyfence produced or rewrote them, so the old help text's "full
  request and response bodies" was wrong in both directions.
  `bench/lab/run.py`, the shipped example of `--record`, runs in
  `mode: audit`, so pointing the lab at a real agent recorded that session
  unredacted without a word. `keyfence exec --record` now prints one line
  on stderr naming the file and what it will hold when the mode is
  `audit` or `block`, the `--record` help text and the lab README say the
  same, and SECURITY.md describes both files: `proxy.log` holds the
  startup summary and one line per detection with host, count and kinds,
  the `CANARY tripped` line names the canary's file, never a value.
- The agent hook recognises a secret-printing command behind the shell
  constructs that wrap one. `env` was refused but `sudo env`, `LC_ALL=C
  env`, `/usr/bin/env`, `eval env`, `command env`, `xargs env`, `bash -c
  env`, `{ env; }` and `env` after `then` or `do` were not, because the
  rule only looked at the start of a line or after `;`, `&`, `|`, `(` and
  a backtick. The same start rule now also accepts `{` and the keywords
  `then`, `do` and `else`, and skips `sudo`, `command`, `eval`, `exec`,
  `xargs`, `nohup`, `time`, `bash -c` and the like, a `VAR=value`
  assignment and an absolute path to the binary, for the environment dumps
  and for the secret manager catalogue alike. The catalogue gains `aws sts
  get-session-token`, `get-federation-token` and `assume-role*`, `aws ecr
  get-login-password`, `aws configure export-credentials`, `gh auth status
  --show-token`, `bw list items`, `kubectl get secret -o custom-columns`,
  and `echo` or `printf` of a `$VARIABLE` whose name looks like a secret.
  `doppler secrets --only-names` prints no values and is no longer
  refused; `doppler secrets`, `download` and `get` still are.
- `keyfence install-hooks claude-code --remove` no longer deletes deny
  rules you wrote yourself when `keyfence-deny-rules.json` is missing.
  0.5.0 started recording the rules it adds in that file and removing only
  those, but with no record, which is the state of every install made with
  0.4.0, it fell back to removing every rule in its own list, so a
  `Read(./.env)` you had added by hand went with them. Without a record
  `--remove` now takes out the hook, leaves the deny rules alone, prints
  the ones that match keyfence's and says there is no way to tell who
  added them; `--remove --force` removes all of those. `--force` without
  `--remove` is an error, and a record that cannot be parsed counts as
  missing. `--remove` also reports how many deny rules it removed.
- The proxy's own log lines are visible again. mitmdump was started with
  `-q`, which silences every log line including keyfence's, so
  `keyfence run` printed nothing after its banner, `~/.keyfence/proxy.log`
  stayed empty on a healthy `keyfence exec`, and the `CANARY tripped`
  warning the docs promised never appeared outside the audit log. mitmdump
  now runs with `termlog_verbosity=warn` and `flow_detail=0`: the
  `REDACT`, `PLACEHOLDER`, `BLOCKED`, `AUDIT` and `CANARY tripped` lines
  and mitmproxy's own warnings (a client that does not trust the CA, for
  instance) show up, while mitmproxy's per-request output and info chatter
  stay out. The startup summary is logged at that level too and carries
  the version, so it is the first line on the terminal for `keyfence run`
  and in `proxy.log` for `keyfence exec`.
- The agent hook refuses the same files in Bash commands as in file tools.
  Paths inside a command were matched by a second, shorter list, so
  `secrets.yaml`, `service-account*.json`, `kubeconfig`, `.envrc`,
  `id_dsa`, `_netrc`, `*.keystore` and files under `.gnupg` were refused
  for `Read` and allowed for `cat`. Every word of the command that looks
  like a path now goes through the one list the file tools use, including
  words inside quotes, after `=` in options and assignments, and in
  `volume:mount` pairs. Relative paths under `.ssh`, `.kube`, `.docker`,
  `.aws` and `.gnupg` are recognised too. A bare name without `/`, `.` or
  `_` such as `cat credentials` is still not treated as a path, so that
  `rg credentials src/` keeps working.
- `keyfence import --from op` raises a clean error when an item from `op item list`
  has no `id` field instead of crashing with a `KeyError` traceback.
- The mitmproxy addon no longer depends on the name mitmproxy gives the
  script module. `keyfence/addon.py` declared the addon only when the module
  name started with `__mitmproxy_script__`, an undocumented detail of
  mitmproxy's loader; on a mismatch mitmdump ran as a plain proxy and every
  request reached the provider unscanned, with nothing on stderr and a
  healthy `keyfence doctor`. The addon is now always declared and reads the
  config and the vault in mitmproxy's `load` hook, so importing
  `keyfence.addon` still touches no files.
- `keyfence exec` checks that the addon is live before starting the
  command: it sends a request for `http://keyfence.invalid/` through the
  proxy, which only the addon answers, and refuses to start the command if
  the answer does not come. `keyfence doctor` runs the same probe against a
  proxy that is already listening and warns when whatever is on the port
  is not keyfence.

## 0.5.0 (2026-09-24)

- `main` carries a `.dev0` version between releases, so `keyfence doctor`
  on a checkout of `main` no longer prints the same version as the build
  published on PyPI.
- pi support. `keyfence install-hooks pi` installs a pi extension that
  refuses `read`, `write`, `edit`, `grep`, `bash` and `powershell` calls
  aimed at secret files or at commands that print secrets, the same rules
  the Claude Code hook uses; `keyfence hook pi` is the gate it calls, and
  `keyfence doctor` reports whether it is installed. The rules now read
  pi's tool names and its `path` argument as well as Claude Code's.
- The system prompt notice goes into the first system message of an
  OpenAI-style request instead of a new one at the end. Providers and
  local servers that require the system message to come first rejected
  the request with a 400.
- Streamed responses no longer end early. The SSE restorer returned an
  empty byte string whenever it had nothing to emit yet, and mitmproxy
  turns that into the terminating zero-length chunk of a chunked
  response, so the client saw the stream finish in the middle. It now
  yields no chunk at all instead. Hit in placeholder mode whenever a
  placeholder was split across SSE events.
- The Claude Code hook now catches commands on any line of a multi-line
  Bash call, after leading whitespace, inside `$( )` and backticks, and
  file names in any letter case. Before, `cd /tmp` followed by `env` on
  the next line passed.
- `keyfence demo` no longer reads or writes the real keyfence home; the
  mitmproxy addon is only instantiated when mitmproxy loads the script.
- `keyfence import --from` keeps only values that look like secrets, the
  same rule as file import; `--all` registers everything; combining
  `--from` with file paths or `--env` is an error; a CLI that does not
  return JSON gives a one-line error.
- `keyfence hook` starts in a fraction of the time: the console script
  serves it from a minimal entry point that imports only the hook module,
  and the rest of the CLI no longer imports mitmproxy unless a command
  needs it.
- `MITMPROXY_CONFDIR` is passed to mitmdump, so the CA keyfence looks for
  and the CA mitmproxy uses are the same.
- `--record` files are created with mode 0600.
- The plugin skills can run only the keyfence subcommands they need.
- `keyfence exec --record FILE` saves the raw traffic as a mitmproxy flows
  file, and `--linger SECONDS` keeps the proxy up after the command exits
  to capture what is sent afterwards.
- `bench/lab/`: a reproducible agent traffic lab. A toy project with
  generated fake secrets and a canary, a runner that wraps any agent
  command in `keyfence exec` with audit mode, and a report that produces
  the comparison table, per-run JSON and a bytes-by-destination chart.

## 0.4.0 (2026-09-11)

- `mode: audit`: log what would be caught and send the request unchanged.
- `keyfence doctor` checks mitmdump, the CA certificate and its system
  trust, config, vault, proxy, shell environment, local capture, the Claude
  Code hook and the audit log, and says what to fix.
- `keyfence demo` shows what each mode does to a fake request, offline.
- `keyfence import --from op|vault|doppler|aws` registers secrets read from
  1Password, HashiCorp Vault, Doppler or AWS Secrets Manager.
- Default hosts include GitHub Copilot, Vertex AI, Azure AI Foundry and
  GitHub Models.
- A Claude Code plugin under `plugin/` ships the hook and the
  `/keyfence:status` and `/keyfence:setup` skills; install with
  `/plugin marketplace add aminueza/keyfence`. The plugin's hook is a
  self-contained Python file, so it protects you before keyfence is
  installed instead of failing open.
- The hook also covers `Grep` on secret files and shell commands that
  print secrets: `env`, `printenv`, `export`, `set`, `printenv` of a
  secret-looking name, `/proc/*/environ`, session-token commands such as
  `gh auth token`, `gcloud auth print-access-token` and
  `az account get-access-token`, and the read commands of the common
  secret manager CLIs. Listing names without values stays allowed.
- `keyfence install-hooks claude-code` also adds `permissions.deny` rules
  for secret files, Claude Code's declarative mechanism that managed
  settings can enforce organisation-wide.
- `keyfence doctor` reports what is only relevant outside `keyfence exec`
  as `info`, so a healthy setup no longer looks like four warnings.
- `keyfence import --from op` reads only the categories that hold secrets
  and the help text recommends `--path <vault>`.
- `SECURITY.md`, a CycloneDX SBOM on every CI run, and unit tests on
  Windows.
- README leads with `uv tool install` and `keyfence exec`, shows the demo
  as an animation, and documents the system-wide certificate trust as the
  exception it is.

## 0.3.4 (2026-09-11)

- The `keyfence exec` environment snapshot lives under
  `~/.keyfence/env/`, and each `exec` removes snapshots older than a
  minute, so a command killed before the proxy came up leaves nothing
  behind for long.
- A command waiting for the vault lock says so on stderr, waits up to 30
  seconds, and then fails with instructions instead of hanging silently.
- The vault lock works on Windows through `msvcrt.locking`.

## 0.3.3 (2026-09-09)

- Two `keyfence import` or `add-secret` commands running at the same time
  could lose one of the secrets and crash with a traceback. Vault updates
  now take a file lock, re-read the file under it, and write through a
  uniquely named temporary file.
- The vault file is validated after parsing: wrong field types or an
  out-of-range `min_length` are reported as a corrupted vault instead of
  silently disabling detection.
- A running proxy keeps its configuration when `config.yaml` is emptied
  or removed; it only reloads a file that parses.
- The proxy prints one line and exits when the vault is corrupted at
  startup, instead of two chained tracebacks.
- `keyfence exec` no longer leaves its temporary environment vault behind
  when killed: the proxy reads it once at startup and deletes it.

## 0.3.2 (2026-09-08)

- A corrupted `vault.json` now produces one clear message from the CLI
  and from the proxy at startup instead of a traceback, and the vault is
  written atomically so a running proxy never reads a half-written file.
- In `placeholder` mode, a compressed SSE response is restored correctly
  when the placeholder is split across events; the buffered path now uses
  the same restorer as the streaming path.
- `config.yaml` is reloaded on a running proxy, like the vault.
- `keyfence run` and `keyfence exec` refuse to start on a port that is
  already in use, with a message that names `-p`.
- `pytest` measures coverage by default, as the docs said it did.
- Documented that headers and the query string are not scanned, and why.

## 0.3.1 (2026-09-08)

- `keyfence run` replaces its own process with mitmdump instead of
  spawning it. Killing `keyfence run` used to leave mitmdump running, and
  with `--local` that orphan kept capturing the named processes system-wide.

## 0.3.0 (2026-09-08)

- `--local` on `keyfence run` and `keyfence exec`: capture traffic by
  process name through mitmproxy's local mode, for tools that ignore proxy
  variables. macOS and Windows.
- `keyfence install-hooks claude-code`: a PreToolUse hook that stops Claude
  Code from reading `.env` files, private keys and credential stores, and
  from running shell commands that touch them. `--project` and `--remove`.
- `keyfence export`: the audit log as JSONL, or as OTLP/HTTP log records
  sent to a collector, with a cursor for incremental runs.
- gitleaks rules that use the `\z` anchor now load on Python 3.12, so the
  same 220 rules apply on every supported version.

## 0.2.2 (2026-09-08)

- During `keyfence exec` the proxy's own output goes to
  `~/.keyfence/proxy.log` instead of the wrapped tool's terminal.

## 0.2.1 (2026-09-08)

- The entropy check skips non-ASCII tokens; a run of Japanese text in
  Claude Code's system prompt was flagged.
- The assignment rule ignores values that are already a redaction token;
  the model's own `TOKEN=[REDACTED]` was redacted again.

## 0.2.0 (2026-09-08)

First release on PyPI.

- Local mitmproxy-based proxy with `block`, `redact` and `placeholder`
  modes; placeholders are restored in streamed responses, even when split
  across SSE events, and are deterministic per secret.
- Vault of salted hashes fed by `keyfence import` (`.env` files and common
  credential stores), `keyfence add-secret` and the environment snapshot
  taken by `keyfence exec`.
- Built-in patterns, the bundled gitleaks ruleset, URL query parameters and
  an entropy check with exclusions for API object ids, base64-encoded JSON,
  lockfile hashes and id, signature and binary fields in JSON bodies.
- Fail-closed: a detector error returns 403.
- A system prompt notice tells the model that redaction tokens are expected.
- `keyfence canary` plants a fake secret that reports which file was read.
- Audit log with masked previews, counts and the JSON key of each finding.
- Reproducible benchmark in `bench/`.

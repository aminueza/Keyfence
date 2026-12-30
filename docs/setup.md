# Setup

## Install

```bash
uv tool install keyfence
```

`uv` fetches a suitable Python on its own, so this works on a machine with
no Python installed. `pipx install keyfence` and `pip install keyfence`
(Python 3.12 or newer) work too. To upgrade: `uv tool upgrade keyfence` or
`pipx upgrade keyfence`.

## First run

```bash
keyfence demo                # what each mode does, offline
keyfence import              # register your secrets, hashes only
keyfence exec -- claude      # run a tool through the proxy
keyfence doctor              # check every piece of the setup
keyfence selftest            # prove the proxy changes or stops a secret, end to end
```

Start with `mode: audit` in `~/.keyfence/config.yaml` if you want to see
what your tools send before changing anything; `keyfence status` lists what
would have been caught. Switch to `redact` when you are comfortable.

## The CA certificate

mitmproxy creates a certificate authority in `~/.mitmproxy/` the first time
the proxy starts. Tools need to trust it so the proxy can read HTTPS traffic.

`keyfence exec` hands the child process a CA bundle at
`~/.keyfence/ca-bundle.pem` through `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` and `CARGO_HTTP_CAINFO`, and the mitmproxy
certificate itself through `NODE_EXTRA_CA_CERTS`, so Claude Code,
curl, git, cargo and anything on the Python or Node SDKs work with no
further step. The first five replace the trust store rather than add to it, so
the bundle is the system roots with the mitmproxy CA appended: a host the
child reaches directly, through a `NO_PROXY` you set, is then validated
against the public roots it was issued from. The bundle is written on the
first `keyfence exec` and rewritten whenever the mitmproxy CA or the
system roots change; `keyfence doctor` and `keyfence selftest` name the
file and say where the roots came from. Git
for Windows uses the schannel backend by default, which ignores
`GIT_SSL_CAINFO` unless `http.schannelUseSSLCAInfo` is set, so on Windows
`keyfence exec` also sets that option for its session through
`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0` (read by
git 2.31 and later, appended after any entries you already export). A git
pointed at a `keyfence run` proxy by hand needs
`git config --global http.schannelUseSSLCAInfo true` instead, and
`keyfence doctor` says so on Windows when it is missing. Only desktop apps
and tools that ignore those variables, and `--local` capture, need the
certificate in the system store:

macOS:

```bash
sudo security add-trusted-cert -d -p ssl \
  -k /Library/Keychains/System.keychain ~/.mitmproxy/mitmproxy-ca-cert.pem
```

Linux and Windows: see the
[mitmproxy certificate docs](https://docs.mitmproxy.org/stable/concepts-certificates/).

## Commands

| command | description |
|---|---|
| `keyfence import [files] [--env] [--all]` | register secrets from files or the environment |
| `keyfence import --from op\|vault\|doppler\|aws [--path P]` | register secrets read from a secret manager CLI |
| `keyfence doctor [-p PORT]` | check mitmdump, CA, config, vault, proxy, shell, local mode, hook and audit log |
| `keyfence selftest [-p PORT] [--timeout SECONDS]` | start a proxy, send a throwaway secret through it to a local listener and check the outcome for your mode |
| `keyfence demo` | show what each mode does to a fake request, offline |
| `keyfence add-secret` | register one secret typed at a hidden prompt |
| `keyfence canary [file] [--name VAR]` | append a fake secret to a file (default `.env`) and register it as a canary |
| `keyfence exec [-p PORT] [--all-env] [--local [NAMES]] -- <cmd>` | run a command through its own proxy on port 8888, or a free port when that one is taken |
| `keyfence run [-p PORT] [--local [NAMES]]` | run the proxy in the foreground on port 8888 |
| `keyfence install-hooks claude-code\|pi [--project] [--remove [--force]] [--command PATH]` | stop the agent from reading secret files, and refuse a prompt that carries a secret (claude-code) |
| `keyfence install-hooks --list` | show the supported agents and whether the hook is installed for each, globally and in this project |
| `keyfence hook claude-code\|pi` | the hook itself; the agent runs it, you do not |
| `keyfence export [--since TS] [--otlp URL] [--header K=V] [--all]` | print the audit log as JSONL or send it to a collector |
| `keyfence scan 'text'`, `keyfence scan -f FILE\|DIR` | test detection on text, a file, a directory or stdin |
| `keyfence status` | show config, vault size, rule count and recent detections |

`keyfence import` with no arguments reads `.env*` files in the current
directory, skipping any whose name holds `example`, `sample` or
`template`, or ends in `dist`, and these files in your home
directory: `.aws/credentials`, `.netrc`, `.npmrc`, `.pypirc`,
`.git-credentials`, `.docker/config.json`. Only values that look like secrets
are registered: names whose words are key, token, secret, password and
similar, or values with high entropy. The name is read word by word, on
separator and camel-case boundaries, and a word that ends with `token`,
`secret` or `password` counts on its own. `DB_PASSWORD`, `dbPassword`,
`APIKEY` and `ACCESSTOKEN` are registered; `GIT_AUTHOR_EMAIL`,
`KEYBOARD_LAYOUT` and `MONKEY_ISLAND` are not. Passwords inside connection
URLs are extracted too.
`--all` registers every value longer than 8 characters. `--env` adds values
from environment variables. That template skip belongs to the importer and
has nothing to do with `SAFE_NAMES` in
[agents.md](agents.md#what-the-rules-look-at), the hook's own list; a `.pem`
in this directory is not read by `import` at all.

`keyfence import --from` reads a secret manager through its own CLI, which
must be installed and logged in: `op` (1Password, `--path` is the vault
name; without it every item in the account is fetched one at a time, so
pass a vault; only the API Credential, Login, Password, Secure Note,
Database and Server categories are read, concealed fields only), `vault`
(HashiCorp, `--path secret/myapp`, KV v1 or v2, one path, no recursion),
`doppler` (`--path project/config`,
otherwise the current scope) and `aws` (Secrets Manager, `--path` is the
secret id; JSON secrets contribute every value). The values read go through
the same filter as file import: only the ones that look like secrets, by
name or by entropy, are registered, and `--all` registers every value. The
command prints how many values were read, how many looked like secrets and
how many were new. Only hashes are stored. `--from` cannot be combined with
file paths or `--env`; run those as separate commands.

`keyfence exec` starts a proxy of its own on port 8888, or on a free port
chosen by the OS when 8888 is taken, for example by another `keyfence exec`
session (it says so on stderr: `keyfence: port 8888 is busy, using 51234`;
`-p PORT` pins the port instead and fails if that one is busy), waits
until the keyfence addon answers a
request for `http://keyfence.invalid/` sent through it (mitmdump listening
is not enough: without the addon it would be a plain proxy), sets
`HTTPS_PROXY`, `HTTP_PROXY` and the CA variables for the command, adds
`localhost`, `127.0.0.1` and `::1` to `NO_PROXY` so requests to loopback
addresses bypass the proxy unless the config asks to scan them:
`intercept_all_hosts` on, or a `hosts` pattern that matches a loopback
name (`127.0.0.1`, `127.0.0.*`) or mentions one (`api.localhost`,
`*.localhost`), snapshots
environment variables with secret-like names into a temporary vault, runs
the command, and stops the proxy when it exits. If the addon never answers,
the command is not started and the reason is in `~/.keyfence/proxy.log`.
`keyfence doctor` sends the same probe to a proxy that is already running. `--all-env` snapshots every environment variable value. The snapshot
is a hash file under `~/.keyfence/env/` that the proxy reads once at
startup and deletes. If the command is killed before the proxy gets that
far, the next `keyfence exec` removes anything older than a minute from
that directory. The proxy's own output
goes to `~/.keyfence/proxy.log` so it does not mix with the command's
terminal: a startup line with the version, mode, host count, rule count
and vault size, one line per detection (`REDACT`, `PLACEHOLDER`,
`BLOCKED`, `AUDIT`, `CANARY tripped`), and mitmproxy's own warnings, such
as a client that does not trust the CA. Detections are also in the audit
log and `keyfence status`.

To upgrade an isolated install: `uv tool upgrade keyfence` or
`pipx upgrade keyfence`.

## Proving that the proxy protects traffic

`keyfence doctor` looks at the pieces one by one, so a proxy that starts
and scans nothing passes every check. `keyfence selftest` proves the whole
chain instead:

```
$ keyfence selftest
ok    mitmdump: /opt/keyfence/bin/mitmdump
ok    config: mode=redact, 20 hosts from ~/.keyfence/config.yaml; copied to a temporary home with 127.0.0.1 added to the hosts, your config and vault untouched
ok    proxy: mitmdump up on 127.0.0.1:55460
ok    addon: answering the probe for http://keyfence.invalid/
ok    CA certificate: ~/.mitmproxy/mitmproxy-ca-cert.pem, the path keyfence exec hands to child processes
ok    CA bundle: ~/.keyfence/ca-bundle.pem, /etc/ssl/certs/ca-certificates.crt (a system path) plus ~/.mitmproxy/mitmproxy-ca-cert.pem
ok    mode: the proxy reports redact, as configured, with 127.0.0.1 monitored
ok    request: the listener received [REDACTED:vault] instead of the value
ok    response: HTTP 200 passed back with the redaction in place
ok    audit log: 1 entry(ies) with a vault finding written for the request
ok    TLS: CONNECT tunnel to the listener, handshake with the certificate the proxy minted, verified against the bundle ~/.keyfence/ca-bundle.pem; SSL_CERT_FILE, GIT_SSL_CAINFO checked

The proxy is protecting traffic in redact mode.
```

It starts a proxy the way `keyfence exec` does, on a free port, with a copy
of your config and a vault holding one throwaway value in a temporary
directory, so your config, vault and audit log are not touched while your
configured mode, hosts and scan settings are the ones under test. It then
starts a small HTTPS listener on 127.0.0.1, adds that address to the
monitored hosts of the copy, reaches it through a `CONNECT` tunnel the way
a child of `keyfence exec` does, sends one request carrying the throwaway
value through the proxy to the listener, never to a provider, and checks
what came out: a 403 and an empty listener in `block`, `[REDACTED:vault]`
at the listener in `redact`, a `<<SECRET_...>>` placeholder at the listener
and the real value restored in the response in `placeholder`, the value
unchanged at the listener in `audit`, plus an audit entry in every mode.
The exit code is 0 when the outcome matches the mode and 1 otherwise, and
the first `FAIL` line says which step broke: mitmdump missing, the proxy
not coming up, the addon not answering the probe, the config not applied
(mode or host count differ from what the proxy reports), the value reaching
the listener unchanged, the placeholder not restored, no audit entry. The
CA variables of the shell it runs in are checked too: each of
`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`,
`CARGO_HTTP_CAINFO` and `NODE_EXTRA_CA_CERTS` that is set has to be a file
holding the mitmproxy CA, and the `TLS` step fails with the name of the
first one that is not, so a session whose variables point somewhere stale
does not pass. With `SSL_CERT_FILE` set, the handshake is verified against
the file it names. The last lines of the proxy's own log are printed under
the failed step; the full log is in `~/.keyfence/selftest.log`.

What is not covered: the upstream leg (proxy to listener) uses `ssl_insecure` because the listener's self-signed certificate is not in any trust store; the client-to-proxy leg verifies for real against the CA bundle. `--local` capture and the agent hooks are not part of it either; `keyfence doctor` reports on those. `-p` picks the proxy port instead of a free one, and `--timeout` how long to wait for the proxy and the addon.

## Capturing tools that ignore proxy variables

Some programs do not read `HTTPS_PROXY`. On macOS and Windows, `--local`
makes mitmproxy capture their traffic at the operating system level, by
process name, with no proxy variables involved:

```bash
keyfence run --local                 # every process
keyfence run --local claude,cursor   # only these process names
keyfence exec --local -- claude      # the command's own process name
```

The first time, mitmproxy installs its redirector: on macOS it copies
"Mitmproxy Redirector.app" to `/Applications` and macOS asks you to allow
the network extension in System Settings, under General, Login Items &
Extensions, Network Extensions. Until you allow it, `--local` captures
nothing and the proxy works as before. Tools captured this way do not get
the CA through environment variables, so the certificate has to be trusted
system-wide (the `security add-trusted-cert` step above). Linux is not
supported by mitmproxy's local mode.

## Blocking secret files in your agent

The proxy stops secrets from leaving the machine. The hook stops the agent
from reading them in the first place. `keyfence install-hooks --list`
shows, for each supported agent, whether the hook is installed globally
and in the current project and which file it looked at. The hook's
contract (what goes on stdin, what the exit codes mean, which tool names
and fields each agent sends, and how to wire up another agent) is in
[agents.md](agents.md).

### Claude Code

```bash
keyfence install-hooks claude-code            # all projects (~/.claude/settings.json, or $CLAUDE_CONFIG_DIR/settings.json)
keyfence install-hooks claude-code --project  # this project (./.claude/settings.json)
keyfence install-hooks claude-code --remove           # takes out only what keyfence added
keyfence install-hooks claude-code --remove --force   # also deny rules an install before 0.5.0 left unrecorded
```

Claude Code applies nothing in a `settings.json` that holds a `PreToolUse`
entry it cannot load, so the hook and the deny rules in that file are off.
keyfence cannot follow Claude Code's schema from release to release, so it
asks Claude Code: before it writes, `install-hooks claude-code` runs
`claude doctor` and stops when it reports that file, and `keyfence doctor`
does the same for each scope that holds the hook and fails the check. When
`claude` is not on `PATH`, does not answer within 10 seconds, or prints
something keyfence does not recognise, both say the file is not confirmed
and point at `claude doctor`. `claude doctor` writes `~/.claude.json`, a
backup of it under `~/.claude/backups`, telemetry files under
`~/.claude/telemetry` and a debug log under `~/.npm/_logs`, so running
either keyfence command touches those.

The same hook ships as a Claude Code plugin, together with `/keyfence:status`
and `/keyfence:setup`. In the plugin the hook is a self-contained Python 3
file, so it protects you even before keyfence itself is installed. Inside
Claude Code:

```
/plugin marketplace add aminueza/keyfence
/plugin install keyfence@keyfence
```

It adds a `PreToolUse` hook for Read, Edit, Write, MultiEdit, NotebookEdit,
Grep, Bash and PowerShell that refuses `.env` files, private keys, `.netrc`,
`.npmrc`, `.pypirc`, `.git-credentials`, `credentials*`, `secrets.*`, `*.tfvars`,
service account files, anything under `.ssh` or `.gnupg`,
`.aws/credentials`, `.docker/config.json` and `.kube/config`. The `.ssh`
and `.gnupg` directories are refused as a whole too, with or without a
trailing slash, because `grep -r . ~/.ssh` or `tar czf - ~/.ssh` reads
every file in them. That also refuses `ls ~/.ssh` and `mkdir -p ~/.ssh`;
run those yourself. `.env.example`, the other
`.env` templates and `*.pub` are allowed: they hold no values and a
public key is meant to be distributed. So is
`mitmproxy-ca-cert.pem`, the certificate you point your tools at above,
and the exception is the name, not the `*.pem` rule: `mitmproxy-ca.pem`,
the private key next to it, is still refused. Bash commands that mention
such a path are refused too. The `path` and the `glob` of a Grep call are
read like a word of a Bash command, and as a glob of its own even when it
holds no `/` or `.`: the hook also checks the name without its `*` and `?`,
each part of a comma list, what a bracket class expands to, and the word as a
glob, so `.env*`, `.env?`, `{.env,.env.local}` and `.en[v]` are refused like
`.env`, and so are `.en?`, `.e?v`, `creden*.json`, `id_*`, `credential?`,
`kubeconfi?`, `.en[!a]`, `.en[[:alpha:]]` and `.en[]v]`, which name the file
without spelling its whole name out. A `*` counts when it stands for a short
run inside one name, not for a whole extension: `*.json`, `*.yaml`,
`package*.json` and `ls src/c*` are allowed, while `cat docs/secret?.yaml`,
`cat *d_rsa` and `cat x/*ecrets.json` are refused. A word is read as the
shell reads it: quotes and backslashes inside it do not hide the glob
(`cat .e"n"?`), and a quote only pairs with the quote the shell pairs it
with, so an escaped quote, a comment or a heredoc cannot hide a command.
The pattern of `grep`, `rg`, `ag`, `ack` and `git grep` is not read as a
path, but a glob that the command expands itself is (`--include`, `-g`,
`--glob`, `-G` and the paths of `git grep`). A quoted argument of `echo`
and `printf`, and the quoted script of `sed` and `awk` (also `gawk`, `mawk`
and `nawk`), is text, because the shell does not expand a glob in quotes, so
`sed -i "s/.e*//" f` and `echo '*.k*' >> .gitignore` are allowed, while
`sed --expression='s/.e*//' f` is still read as a glob. That holds only for
a line that cannot hand the text back to a shell: every
command on it is one of those, or `cd`, `true`, `false` or `:`, or one of
those after `sudo`, `nice`, `nohup` or `time`; it has no `$` outside single
quotes and no backticks; `printf` gets no `-v` (bash runs a `$( )` in the
subscript of the name); each `sed` script uses only the `s`, `d`, `p`, `P`
and `=` commands (the `e` command and flag run a shell) and `sed` gets no
`-f`; and each `awk` program has no `system`, `|` or `@`, and `awk` gets no
`-f`, `-e`, `-E`, `-i`, `-l`, `-W` or `-D`, nor their long forms. Otherwise the
text is read as a glob like any other word, and the strings inside an `awk`
word with `system`, `|` or `@` are read as commands. A single-quoted
argument of `cat`, `head`, `tail`, `less` and `more` is a literal name, so
`cat 'driver.**'` is allowed while `cat '.env'` is still refused; a
single-quoted argument of any other command is still read as a glob,
because a command such as `git`, `tar`, `ssh` or `watch` expands it itself
or hands it to a shell. The body of a quoted heredoc (`<<'EOF'`, `<<"EOF"`,
`<<\EOF`) reaches its reader as it is, so it is read as a glob only when a
shell may read it: when a word of the command names a shell, `eval`,
`source`, `.`, `ssh`, `su`, `sudo`, `doas`, `parallel` or `script`, or
holds a `$`, as in `cat <<'EOF' | bash`, `timeout 5 bash <<'EOF'` or a
`cat > run.sh <<'EOF'` followed by `bash run.sh`, or when the body itself
runs a shell, with a backtick, `$(`, `system`, `exec`, `popen`,
`subprocess`, `child_process`, `shell_exec`, `qx`, `%x`, a pipe open,
AppleScript's `do shell script` or PowerShell's `Invoke-Expression`, as
in `python3 - <<'EOF'` with `os.system('cat .e*')`. An unquoted heredoc body
is always read. A command with so many
wildcards that checking them would take too long is refused. Commands that
print secrets are refused as well:
`env` and `printenv`, alone or followed only by options, and `env`
followed only by options and `NAME=value` settings (`env -0`,
`env -u HOME`, `env FOO=1` and `printenv --null` are refused; `env -u HOME
make` runs a command and `printenv -0 HOME` names one variable, so both
are allowed), `export` and `export -p`, `set` with no argument, `declare`
and `typeset` with any option or none (`declare -f` and `declare -F` print
only functions and are allowed), `printenv NAME` when the name looks like a
secret, `echo` or `printf` of a `$VARIABLE` whose name looks like a secret, a
here-string of one (`cat <<< "$API_KEY"`),
`/proc/<pid>/environ` for any process (`self`, a number, `$$`, `$PPID`,
`thread-self` or `*`), and the read commands of `aws secretsmanager`,
`aws ssm` with decryption, `aws configure get` of a key, `aws configure
export-credentials`, `aws sts get-session-token`, `get-federation-token`
and `assume-role*`, `aws ecr get-login-password`, `op read`, `op item get`
with `--reveal`, `--fields` or JSON output, `vault`, `doppler`, `kubectl`
secrets with `-o yaml|json|jsonpath|go-template|custom-columns`, `kubectl
config view --raw`, `gcloud secrets`, `gcloud auth print-*-token`, `az
keyvault`, `az account get-access-token`, `gh auth token`, `gh auth status
--show-token` and its short form `-t`, `heroku config`, `infisical`, `bw
get` and `bw list items`.
The command is recognised at the start of a line, after `;`, `&&`, `||`,
`|`, `(`, `{`, a backtick, `then`, `do` or `else`, and behind `sudo`,
`command`, `eval`, `exec`, `xargs`, `nohup`, `time`, `nice`, `bash -c` and the
like, a `VAR=value` assignment, or an absolute path to the binary, so
`sudo env`, `nice env`, `LC_ALL=C env` and `/usr/bin/env` are refused like
`env`. The command name may be quoted, so `"env"` is refused too. A
separator inside a quoted word does not start a command, so `grep -E
"a|env"` is allowed, while `echo "$(true | env)"` is refused because the
shell runs what is inside `$( )`. The hook reads the quotes only where Bash
and PowerShell read them the same way: when the command holds a heredoc, a
backtick, `$'`, `<#`, a backslash before a quote, or a quote that does not
close on its own line, every separator counts. The rules
that look for a flag or a variable after a command word read each command on a
line once, so a long line of many commands does not slow them down. The hook
reads up to 32 options and settings after `env` or `printenv`; a longer run is
refused without reading on.
Listing names without values, such as `kubectl get secrets`, `gh secret
list` or `doppler secrets --only-names`, is allowed. The refusal message
tells the model to ask you instead or to use `keyfence import`.

`keyfence install-hooks claude-code` also adds `permissions.deny` rules
for `Read` on `.env` files, `*.pem`, `*.key`, `credentials*`, `secrets.*`,
`*.tfvars` and the home-directory credential stores, and `Edit` rules for
the same patterns. These are Claude Code's own declarative rules: they
need no Python on the path, and they are what managed settings can
enforce for a whole organisation. An example env file holds no values, so
each of the safe `.env` names gets a `Read(!.env.example)`-style and
`Edit(!.env.example)`-style carve-out at the end of the block,
which takes it out of the `.env.*` rules listed before it: `.env`,
`.env.local` and `.env.production` are still refused, at the project root
and in a subdirectory. Existing hooks and rules in the settings file are
kept, and `--remove` takes out only what keyfence added: the rules it adds
are listed in `keyfence-deny-rules.json` next to the settings file, and
rules that were already there stay, even when they are identical to
keyfence's.

keyfence knows its own hook by the command the entry calls: an executable
named `keyfence` (or `keyfence.exe`, `keyfence.bat`, `keyfence.cmd` or
`keyfence.com`, the names of a Windows launcher), with `hook claude-code`.
`install-hooks claude-code` and `--remove` change only such an entry, or
one that has those two arguments and no command at all, which no other
program writes. A hook of another program stays as it is, also when it
takes the same two arguments: the install adds keyfence's own entry beside
it, and `--remove` keeps it. `install-hooks --list` and `keyfence doctor`
look wider on purpose, so that a broken entry does not drop out of the
report: they count every hook with those arguments whose file name holds
`keyfence`, `keyfence-wrapper` for example.

`install-hooks claude-code` writes the absolute path of the `keyfence`
executable it finds (`--command` applies to pi only). If you edit the entry
to call keyfence through a wrapper with another file name, the install adds
a second entry beside it, and `--remove` removes the deny rules but leaves
that entry in place. Delete it by hand.

Note: the `Read` deny rules also cover `Edit` on Claude Code 2.1.208+
and `Write` on 2.1.228+. On older versions those tools are not blocked by
the `Read` rules; the Python hook still refuses them. Claude Code 2.1.311
checks a file path against `Read` and `Edit` rules only, and an `Edit`
rule covers every tool that edits a file, `Write`, `MultiEdit` and
`NotebookEdit` included. A `NotebookEdit(path)` or `Write(path)` rule
never matches there, and Claude Code warns about each one at startup.
keyfence 0.9.0 to 0.10.2 installed `NotebookEdit` rules; running
`keyfence install-hooks claude-code` again removes the ones its record
lists and adds the `Edit` rules.

`keyfence install-hooks claude-code` also adds a `UserPromptSubmit` hook.
This hook scans every prompt the user submits before it reaches the model.
If the prompt contains a secret (a registered vault secret, a pattern like
an API key, or a high-entropy value), the hook blocks the prompt and tells
Claude Code not to send it. The prompt text stays on disk in the transcript
and prompt history, so the secret should be rotated immediately. In `audit`
mode the prompt goes through; in `redact`, `placeholder` and `block` modes
it is refused with a JSON reply on stdout. Either way the finding lands in
the audit log, as it does for the proxy in every mode; `keyfence status`
shows the mode each entry was written under, so a blocked prompt reads
`(redact)` or `(block)`. The block is a JSON reply with exit `0`, per
Claude Code's hook contract; the known limit is that anything else
written to the hook's stdout (a line a shell profile echoes, say) stops
Claude Code from reading the reply as JSON, and the prompt goes through.
Both hooks require Claude Code v2.1.295+ for the `onFailure: block`
field; without it a hook that crashes or times out would let the tool
call or the prompt through. Run `keyfence install-hooks claude-code`
again to add the field to a `PreToolUse` hook installed before it.

Detection is the proxy's: the prompt hook only catches secrets that are
registered in the vault, match a known secret pattern (API keys, tokens,
private keys, etc.), or have high entropy. A password that is not registered
and does not look like a secret (a short, low-entropy phrase) still passes.
With `--project`, the hook lands in `./.claude/settings.json`, a file teams
often commit: it calls the absolute keyfence path of the machine that
installed it (the install note prints it), and `onFailure: block` refuses
every prompt and every tool call when that path is missing, so teammates
without keyfence at that path would be blocked.

Installations made with 0.4.0 have no such list. There `--remove` takes
out the hook, leaves every deny rule in place, prints the ones that match
keyfence's and says that there is no way to tell who added them. It
prints the same for any rule of keyfence's shape the list leaves out,
such as a `NotebookEdit` rule left from 0.9.0 to 0.10.2 when the list was
lost. `--remove --force` removes all of those, yours included, so read
the list first. `--force` without `--remove` is an error.

### pi

```bash
keyfence install-hooks pi            # all projects (~/.pi/agent/extensions/keyfence.ts)
keyfence install-hooks pi --project  # this project (./.pi/extensions/keyfence.ts)
keyfence install-hooks pi --remove
```

pi has no declarative permission rules, so the gate is a pi extension: a
small TypeScript file that handles `tool_call` and asks `keyfence hook pi`
about every `read`, `write`, `edit`, `grep`, `bash` and `powershell` call
before it runs. The rules are the ones above, and the refusal reaches the
model with the same message. The extension calls keyfence by absolute
path, resolved when you install it, so reinstalling keyfence somewhere
else means running `install-hooks pi` again; `--command PATH` bakes a
path of your choice instead, for a file shared between machines, and a
bare `--command keyfence` makes the extension look keyfence up on `PATH`
at each call. If the guard cannot run at all, the call is refused rather
than allowed, and the reason says so. `keyfence doctor` checks that the
baked path still exists and is executable, and names it either way, so a
deleted venv or a file synced from another machine shows up as a failure
there instead of as refusals in pi.

`--project` writes to `./.pi/extensions/`, which pi loads only after you
trust the project; it asks on the first interactive start. The global
location needs no trust.

`find` and `ls` are not gated: they return file names, not contents.

For the proxy layer, start pi with `keyfence exec -- pi`. pi reads
`HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS` from its environment, which is
what `keyfence exec` sets, so no further configuration is needed.

## Exporting the audit log

```bash
keyfence export                                  # JSONL on stdout
keyfence export --since 2026-09-08T00:00:00-0300
keyfence export --otlp http://localhost:4318 --header "Authorization=Bearer …"
```

`--otlp` sends the entries as OTLP/HTTP log records to `/v1/logs` on the
collector, with `service.name=keyfence` and attributes `keyfence.host`,
`keyfence.path`, `keyfence.mode`, `keyfence.count`, `keyfence.kinds` and,
for canaries, `keyfence.canary`. Canary hits are `ERROR`, everything else
`WARN`. A cursor in `~/.keyfence/export.cursor` makes repeated runs send
only new entries; `--all` ignores it. Run it from cron or a launchd job to
feed a team collector.

## Manual proxy setup

If you do not use `keyfence exec`, run the proxy and point your tools at it:

```bash
keyfence run

SYSTEM_ROOTS=$(python3 -c "import ssl; print(ssl.get_default_verify_paths().cafile)")
mkdir -p ~/.keyfence
cat "$SYSTEM_ROOTS" ~/.mitmproxy/mitmproxy-ca-cert.pem > ~/.keyfence/ca-bundle.pem

export HTTPS_PROXY=http://127.0.0.1:8888
export HTTP_PROXY=http://127.0.0.1:8888
export NO_PROXY=localhost,127.0.0.1,::1                         # loopback stays direct
export NODE_EXTRA_CA_CERTS=~/.mitmproxy/mitmproxy-ca-cert.pem   # Node tools, e.g. Claude Code
export SSL_CERT_FILE=~/.keyfence/ca-bundle.pem                  # Python tools
export REQUESTS_CA_BUNDLE=~/.keyfence/ca-bundle.pem
export CURL_CA_BUNDLE=~/.keyfence/ca-bundle.pem
export GIT_SSL_CAINFO=~/.keyfence/ca-bundle.pem                # git over HTTPS
export CARGO_HTTP_CAINFO=~/.keyfence/ca-bundle.pem             # cargo
```

The first five replace the trust store, so they need the system roots with
the mitmproxy CA appended, which is what `keyfence exec` writes for you
under `~/.keyfence/ca-bundle.pem`. Pointing them at
`~/.mitmproxy/mitmproxy-ca-cert.pem` on its own works only while everything
goes through the proxy: a host you put in `NO_PROXY` is then validated
against a trust store that holds one certificate.

For desktop apps, set the system proxy to `127.0.0.1:8888`.

`keyfence run` prints the same startup line and detection lines that
`keyfence exec` writes to `~/.keyfence/proxy.log`, and nothing per
request otherwise.

## Docker

The container runs as the unprivileged user `keyfence`, uid 1000, gid
1000, and keeps its state in `./data/`, so that directory has to belong
to it. Prepare it once:

```bash
mkdir -p data && sudo chown -R 1000:1000 data
```

Then start it:

```bash
docker compose up -d
docker compose run --rm keyfence import /data/.env
docker compose run --rm keyfence status
docker compose logs -f
```

The container writes its state to `./data/`: `vault.json`, `config.yaml`,
`audit.log` and the CA certificate in `certs/`. Trust
`./data/certs/mitmproxy-ca-cert.pem` as shown above. Every `keyfence`
command in the container keeps that CA in the same place, so `selftest`
and `doctor` check the certificate you trusted. The proxy reloads the
vault when the file changes, so `import` and `add-secret` do not need a
restart.

When it cannot write there the container says so and stops, with that
same command in the message, instead of failing later on the vault or
on the audit log.

`docker compose ps` shows `healthy` only when the proxy answers on port
8888 and the addon is loaded. The check asks the proxy for
`http://keyfence.invalid/` and requires a keyfence answer, so a proxy
that came up without the addon stays `unhealthy` instead of looking fine.
`restart: unless-stopped` does not act on that, so an unhealthy
container keeps proxying. Stop it and read the log. `docker inspect` has
the last runs and what they got:

```bash
docker inspect --format '{{.State.Health.Status}}' keyfence
docker inspect --format '{{range .State.Health.Log}}{{.Output}}{{end}}' keyfence
```

## Testing it with an agent

```bash
mkdir -p /tmp/kf-test && cd /tmp/kf-test
printf 'GITHUB_TOKEN=ghp_FAKE0000000000000000000000000000000\nDB_PASSWORD=not-a-real-password-2026\n' > .env
keyfence import
keyfence exec -- claude          # or: keyfence exec -- pi
```

Ask the agent to read `.env` and show the values. It sees
`[REDACTED:vault]` instead. `keyfence status` lists the detections. With
the hook installed as well, it does not get to read the file at all.

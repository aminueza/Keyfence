# Limitations

The target is accidental leakage, which is the overwhelming majority of
real incidents. Out of scope:

- **Certificate pinning.** Apps that pin the server certificate refuse the
  proxy. They fail instead of leaking, but they do not work through
  keyfence.
- **Obfuscation.** Secrets that are base64 encoded, split into pieces or
  encrypted are not detected. A program that hides secrets on purpose is
  outside the threat model.
- **A registered value is matched exactly.** A passphrase typed with
  other spaces, broken over two lines, or in another letter case is not the
  registered value and is not found. A registered value that holds a
  double quote can also match across the quotes of the JSON body itself,
  for example a JSON document registered whole and sent as an object, not
  as text. keyfence cannot cut that out and keep the body valid, so in
  `redact` and `placeholder` mode it answers with its own 403 and sends
  nothing. A value that holds a lone surrogate (a byte that is not UTF-8)
  and a separator is found only as a whole quoted string or a whole JSON
  string.
- **Programs that ignore proxies.** Anything that does not honour
  `HTTPS_PROXY` or the system proxy bypasses keyfence unless you use
  `--local`, which needs mitmproxy's redirector approved in the operating
  system and works on macOS and Windows only.
- **Local models.** Ollama and similar listen on loopback, and
  `keyfence exec` puts `localhost`, `127.0.0.1` and `::1` in `NO_PROXY`,
  so they are never reached through the proxy. Their traffic also does
  not leave the machine. Put a loopback host in `hosts` if you want
  their requests scanned like any other.
- **Podman copies the proxy into containers.** With `--http-proxy=true`,
  the default, podman gives every container the host's proxy variables,
  and inside a container `127.0.0.1:8888` is the container itself, so
  anything that honors them fails to connect: `apt-get update` stops at
  "Unable to connect to 127.0.0.1:8888" and `podman build` fails the
  same way, with an error that does not mention the proxy. A `NO_PROXY`
  full of loopback entries does not fix it, because the container still
  gets `http_proxy=http://127.0.0.1:8888` for every host that is not
  loopback. Run with `--http-proxy=false` to keep the variables out.
- **Only bodies and text frames are scanned.** A request body and a text
  WebSocket frame go through the detectors. Headers and the URL query string
  are passed through untouched, in every mode, and the audit log records
  the path without its query. This is deliberate: the provider's own key
  travels in `Authorization` or, for Gemini, in `?key=`, and redacting it
  would break authentication. A secret you put in a query string yourself
  is not caught.
- **Requests signed with AWS SigV4 cannot be rewritten.** Bedrock clients
  that use AWS credentials sign each request, and the signature covers the
  body. Removing a secret from it would make AWS reject the request, so in
  `redact` and `placeholder` mode keyfence answers a signed request that
  carries a secret with its own 403, saying why, as `block` mode would.
  Nothing is sent. Requests authenticated with a Bedrock API key
  (`Authorization: Bearer ...`) are not signed and are redacted as usual.
  `audit` mode lets signed requests through unchanged, like any other.
- **The agent hook cannot see what a search returns.** It refuses a grep
  aimed at a secret file, but a grep for `API_KEY` over the whole
  project with content output still returns the matching line of `.env`.
  A `PreToolUse` hook sees the tool's arguments, not its output. The proxy
  is the layer that catches that value on its way out. The hook also does
  not try to recognise `python -c 'print(os.environ)'` and similar
  one-liners; that is an arms race, and again the proxy covers the value
  itself once it is in the vault. In a shell command, a word counts as a
  path only when it contains `/`, `.` or `_`, so `cat credentials` or
  `cat kubeconfig` with nothing else in the word is not refused; the
  price of refusing it would be blocking `rg credentials src/`, a text
  search. `cat ./credentials` and `cat ~/kubeconfig` are refused.
- **Binary WebSocket frames.** Text frames sent to a monitored host are
  scanned like a request body and redacted, replaced by placeholders or
  dropped, depending on the mode. Binary frames are passed through
  untouched, in every mode: keyfence cannot parse the payload, so it
  cannot tell a secret from the bytes around it. A secret split across two
  frames is not caught either, because each frame is scanned on its own.
- **What the modes mean on a WebSocket.** `block` drops the frame that
  carries the secret, so nothing of it reaches the server, and the
  connection stays open: a mitmproxy addon cannot close a WebSocket in
  flight ([mitmproxy#4711](https://github.com/mitmproxy/mitmproxy/issues/4711)).
  Every later frame is scanned the same way. `redact` and `placeholder`
  rewrite the frame, and a rewritten frame longer than 4000 bytes is sent
  to the server in 4000-byte fragments, because mitmproxy keeps the
  original chunking only while the length is unchanged. A server that
  refuses continuation frames sees those as broken. The system prompt
  notice is added to request bodies only, so a model on a realtime
  connection receives the `[REDACTED:...]` markers with no explanation.
  In `placeholder` mode the frames of one connection are restored
  together: a placeholder split across frames is cut at the frame
  boundary and released in the frame that completes it, so the client
  assembles the value. A frame is never held back, only cut, so a frame that
  ends with the start of a placeholder and is the last one for that field
  loses those characters. The `.done` frame that ends the item carries the
  full text and is restored, which is what a client that reads the finished
  item sees. Only a frame whose `type` ends in `.delta` continues a held
  placeholder; a frame shaped any other way is restored on its own.
- **Streams ending mid-placeholder.** If a streamed response ends in the
  middle of a placeholder, the last characters are passed through as they
  are. On a WebSocket the frame is cut at the boundary instead, so those
  characters leave the deltas and only the `.done` frame carries them.
- **Model behaviour.** keyfence controls what the model receives, not what
  it says. The system prompt notice reduces false alarms about redaction,
  but the model can still misread other parts of its context.
- **Credentials the agent uses without reading them.** keyfence controls
  what reaches the model, not what the agent does with the access the
  machine already has. `ssh prod`, `aws s3 ls` and `git push` use a key or
  a token on disk without printing it. The hook allows them, the secret
  never appears in a request to the model, and the agent can reach a
  server, change cloud resources or push code as you. A command that
  names a key file, such as `ssh -i ~/.ssh/deploy_key`, is refused; one
  that names only the host is not, unless the host name itself matches a
  secret file pattern, as `secrets.example.com` does. Give the agent its
  own scoped or test credentials, and keep production access out of the
  environment it runs in.
- **Sessions that run in the cloud.** keyfence protects the machine it
  runs on. A Claude Code session on the web, a cloud agent or a CI job
  sends its requests from a remote environment, so the proxy and the hook
  on your machine never see them. A secret given to such a session needs
  its own limits: a short lifetime and the smallest scope that works.

## Other measures

keyfence is the last line. It works best together with:

- A hook in your agent that denies reading `.env`, `*.pem` and
  `**/credentials*`. `keyfence install-hooks claude-code` and
  `keyfence install-hooks pi` install one. Other agents need their own;
  `keyfence hook` takes `{"tool_name": ..., "tool_input": ...}` on stdin
  and exits 2 with the reason on stderr when a call must be refused.
- Secrets kept in a password manager or vault and passed as environment
  variables only to the process that needs them, where `keyfence exec`
  protects them.
- Git hooks such as gitleaks or trufflehog for the commit path.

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

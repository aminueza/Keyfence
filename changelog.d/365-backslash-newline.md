- A backslash at the end of a line no longer hides a secret command or a
  secret file from the hook. Bash joins the two lines into one, so `gh \`
  with `auth token` on the next line runs `gh auth token`, and `cat .e\` with
  `nv` on the next line opens `.env`, but the hook read the words as written
  and allowed both. A Bash command that holds a backslash-newline is now also
  read with its lines joined: once as bash joins them (not inside single
  quotes, `$'...'`, comments or a quoted heredoc body, nor across arithmetic
  read as a heredoc), once more line by line, again with a backslash before a
  CRLF read as a continuation (Git Bash), and once with every backslash-newline
  joined. It is refused when any reading is refused, so every command that was
  refused before still is. The last reading can refuse a quoted text that only
  spells a secret once joined, such as `echo 'cat .e\` with `nv'` on the next
  line (issue #365).

- A backslash at the end of a line no longer hides a secret command or a
  secret file from the hook. Bash joins the two lines into one, so `gh \`
  with `auth token` on the next line runs `gh auth token`, and `cat .e\` with
  `nv` on the next line opens `.env`, but the hook read the words as written
  and allowed both. A Bash command that holds a backslash-newline outside
  single quotes is now also read with those lines joined, and it is refused
  when either reading is refused, so every command that was refused before
  still is (issue #365).

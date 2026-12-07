- A backtick at the end of a line no longer hides a secret command from the
  hook when the call comes from the PowerShell tool: PowerShell joins such a
  line with the next one, so the hook read `gh ` and `auth token` as two words
  and allowed the command. It now reads the command with those joins removed
  as well, and refuses it when any reading refuses. A backtick-newline inside
  a single-quoted string is left as written, so `Write-Output 'cat .e` with
  `nv'` on the next line stays allowed; a string that opens on an earlier line
  is still refused (issue #368).

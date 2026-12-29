- The hook no longer refuses a word ending in `.**` in a quoted heredoc
  that no shell reads, or in a single-quoted argument of `cat`, `head`,
  `tail`, `less` or `more`. `python3 - <<'EOF'` with `driver.**` in its
  body, and `cat 'driver.**'`, were refused as a glob that could reach a
  secret file, though the shell passes both as they are. A quoted heredoc
  is still read as a glob when the command names a shell, `eval`,
  `source`, `ssh`, `su` or `sudo`, or holds a `$`, and when the body runs a
  shell from inside it, with a backtick, `$(`, `system`, `exec`, `popen`,
  `subprocess`, `child_process`, `shell_exec`, `qx`, `%x`, a pipe open,
  AppleScript's `do shell script` or PowerShell's `Invoke-Expression`. A
  single-quoted argument of any other command is still read as a glob
  (issue #407).

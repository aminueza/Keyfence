- The hook no longer refuses a word ending in `.**` in a quoted heredoc
  that no shell reads, or in a single-quoted argument of `cat`, `head`,
  `tail`, `less` or `more`. `python3 - <<'EOF'` with `driver.**` in its
  body, and `cat 'driver.**'`, were refused as a glob that could reach a
  secret file, though the shell passes both as they are. A quoted heredoc
  in a command that names a shell, `eval`, `source`, `ssh`, `su` or `sudo`,
  or holds a `$`, is still read as a glob, and so is a single-quoted
  argument of any other command (issue #407).

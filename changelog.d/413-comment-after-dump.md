- The hook now refuses a dump command followed by a comment, so `env # x`,
  `printenv # x`, `set # x` and `export -p # x` are blocked instead of allowed:
  the shell ignores the comment, so the command still printed the environment.
  A `#` glued to the word (`env#x`) stays part of the word, as in Bash
  (issue #413).

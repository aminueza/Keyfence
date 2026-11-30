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

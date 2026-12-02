- A wildcard no longer names a secret file without naming it: `cat .en?`,
  `cat .e?v`, `cat creden*.json`, `cat id_*`, `cat .en[!a]`,
  `cat .en[[:alpha:]]`, `cat .en[]v]`, `cat prod.en?`, `cat *.en?` and
  `cat *d_rsa` are refused now. Each word of a command is read as a glob too,
  and a glob that can name one of the sensitive names is refused, with `[^`,
  POSIX classes, collating symbols, escaped range ends and a `]` first in a
  class read the way the shell reads them. A `*` counts when it stands for a
  short run inside one name, not for a whole extension, so `*.json`, `*.yaml`,
  `package*.json` and `ls src/c*` stay allowed. The `glob` and the `path` of a
  Grep call are read as globs even when they hold no `/` or `.`, so
  `credential?` and `kubeconfi?` are refused there (issue #277).
- A glob that names ordinary files as easily as it names a secret is left
  alone, so `ls .*`, `ls *.*`, `cat config.*` and `ls s*.py` stay allowed, and
  the pattern argument of `grep`, `rg` and `git grep` is not read as a path.
  A glob that the search command expands itself (`--include`, `-g`) is still
  read, quotes and backslashes inside a word do not hide a glob, and an
  escaped quote, a comment or a heredoc no longer hides a command.

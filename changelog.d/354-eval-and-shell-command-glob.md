- A glob in a quoted piece that `eval` runs again is read now, the way the
  double-quoted `$(` case already was: `eval echo '$(cat .e*)'` and
  `eval "cat \".e*\""` are refused. The words after `sh -c` and `bash -c` are
  read as a command line too, so `bash -c 'cat id_*'`, `sh -c 'cat id_r*'`
  and `bash -c 'cat .npmr?'` are refused. The text of a `sed` `e` command is
  read as a command line too, so `sed '1e cat id_*' f` is refused. `eval
  "$(ssh-agent -s)"`, `eval echo hello` and `sed 's/x/y/' f` stay allowed
  (issue #354).

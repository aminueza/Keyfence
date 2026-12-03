- A quoted word of `echo`, `printf`, `sed` and `awk` is no longer read as a
  glob that names a secret file: `sed -i "s/.e*//" f`,
  `echo '*.k*' >> .gitignore`, `printf '%s\n' '.e*' > patterns.txt` and
  `awk '/id_*/' log.txt` are allowed again. It is still read as a glob when a
  shell can expand it: inside `$( )`, backticks or a subshell, after `eval`,
  when the output goes to a pipe, when the line also runs a shell, in a `sed`
  script with the `e` command or flag, and in an `awk` program with
  `system` or `|`, whose strings are now read as commands, so
  `awk 'BEGIN{system("cat .e*")}'` is refused (issue #350).

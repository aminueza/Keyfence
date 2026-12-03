- A quoted argument of `echo` and `printf`, and the quoted script of `sed`
  and `awk`, is no longer read as a glob that names a secret file:
  `sed -i "s/.e*//" f`, `echo '*.k*' >> .gitignore`,
  `printf '%s\n' '.e*' > patterns.txt` and `awk '/id_*/' log.txt` are allowed
  again. That holds only on a line that cannot hand the text back to a shell:
  every other command on it is `cd`, `true`, `false` or `:`, or runs through
  `sudo`, `nice`, `nohup` or `time` into one of these commands, there is no
  `$` outside single quotes and no backtick, and the `sed` and `awk` scripts
  cannot run a command or load a file. The strings inside an `awk` word with
  `system`, `|` or `@` are now read as commands, so
  `awk 'BEGIN{system("cat .e*")}'` is refused (issue #350).

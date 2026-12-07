- A glob attached to a short option is read now, as a glob in a word of its
  own already was: `sed -e'e cat .e*' f`, `sed -e's/.e*//' f` and
  `awk -f.e* x` are refused. `ls -la`, `rm -rf build/*` and
  `tar -czf out.tgz src` stay allowed. Text in the value of a short option is
  read as a glob too, so `git log -S'id_*'` is refused (issue #357).

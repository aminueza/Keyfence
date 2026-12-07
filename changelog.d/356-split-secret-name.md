- A secret file whose name is split by quotes, a backslash or a `$'...'`
  escape is refused, so `cat '.e'nv`, `cat .e\nv`, `cat $'\056env'` and
  `cat $'\x2eenv'` no longer open `.env`. A `$'...'` piece ends at its
  first NUL, as in bash, so `cat $'.env\0x'` is refused too. A quoted example file, `echo $'a\tb'`
  and `printf '%s\n' x` stay allowed (issue #356).

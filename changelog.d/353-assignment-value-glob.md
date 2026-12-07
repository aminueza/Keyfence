- The value of a `NAME=value` word is read as a glob. Bash does not expand
  a glob in an assignment, so `x=.e*` keeps the text, and a later unquoted
  `$x` expands it to `.env`. `x=.e*; cat $x`, `x='.e*'; cat $x` and
  `export x=.e*; cat $x` are refused now, and `FOO=1 make` and
  `x=1; echo $x` stay allowed (issue #353).

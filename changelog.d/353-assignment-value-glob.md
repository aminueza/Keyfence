- The value of a `NAME=value` word is read as a glob now, so a wildcard that
  reaches a secret file through the variable is caught: `x=.e*; cat $x`,
  `x='.e*'; cat $x` and `X=.e*` are refused, and so is a command that only
  uses it inside quotes, `x=.e*; echo "$x"`. `FOO=1 grep "id_*" src`,
  `FOO=1 make` and `x=1; echo $x` stay allowed (issue #353).

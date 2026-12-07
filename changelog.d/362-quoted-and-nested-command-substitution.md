- A `NAME=value` prefix no longer hides the command after it when its value
  holds a quoted string inside a `$( )`, a `$( )` inside double quotes or a
  parenthesis inside a `$( )`. Those values ended early before, so
  `X="$(echo "a b")" gh auth token`, `X=$(echo "a)b c") gh auth token` and
  `N=$(( (a+(b*2)) )) gh auth token` were allowed and are refused now, and
  the same values in front of `ls` stay allowed (issue #362).

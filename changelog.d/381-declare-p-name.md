- `declare -p NAME` and `typeset -p NAME` print the value of a variable and
  are refused now, as the bare `declare -p` already was. `declare NAME` and
  `typeset NAME` with no option are refused too, because zsh prints the
  value for them. A declaration with other options, such as `declare -a arr`
  or `declare -x X`, stays allowed, and so does `declare -f`. A function
  listing no longer hides a dump after it on the same line:
  `declare -f my_func; env` is refused (issue #381).

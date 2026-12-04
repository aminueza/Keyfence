- A separator after `declare -f`, `declare -F` or `typeset -f` no longer
  hides a following `env` or `printenv` from the hook. The end of a function
  declaration match now looks ahead to the separator instead of consuming it,
  so the next command is still inspected (issue #366).

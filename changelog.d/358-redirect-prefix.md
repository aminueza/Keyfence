- A redirect in front of the command no longer hides it: `2>&1 gh auth
  token`, `>/dev/null doppler secrets`, `{fd}>log gh auth token` and
  `sudo 2>&1 -u root gh auth token` are refused now. The redirect word is
  one more command prefix, read between two prefixes and inside the option
  list of `env`, `timeout`, `doas` and `stdbuf`. An option of a redirect
  prefix no longer swallows the next redirect as its argument, so
  `>a -b >a gh auth token` is read to the end. A redirect target holding
  more than 16 of `{`, `${ }`, `( )`, a backtick, a redirect, a `$` or an
  escaped `;&|()<>` is refused with a reason instead of passing unread.
  The `&` of `&>` and `&>>` is no longer read as a command separator, so
  `ls &>/dev/null env` stays allowed.
  A redirect target that holds a backtick, a bare `{`, an escaped
  operator or a `then`, `do` or `else` word is not read as a prefix, and
  a redirect word read as a prefix is never also read as the value of a
  wrapper option, so a long
  run of redirects is decided in linear time. The `|` of `>|` is no
  longer read as a pipe. `>&env`, `>&gh auth token` and `>|env` are
  allowed now: bash writes to a file named by the word and runs nothing. The guard keeps to regex
  features of Python 3.9 (issue #358).

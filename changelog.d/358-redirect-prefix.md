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
  `ls &>/dev/null env` stays allowed (issue #358).

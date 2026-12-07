- The Bash hook no longer holds a long line of command prefixes past its
  10 second timeout, which refused the call because the guard could not
  finish. The hook now reads the chain of prefixes after each command start
  once, forward, and tries each rule only where a chain can end, instead of
  reading the rest of the line again from every command start. A 16 KB line
  of `X={ ` with `; gh auth token` at its end is refused in 0.03 s, and a
  100 KB line of prefixes is decided in under 0.5 s. Every decision is the
  same as before (issue #360).

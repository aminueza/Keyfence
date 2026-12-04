- The Bash hook no longer holds a long line of command prefixes past its
  10 second timeout, which refused the call because the guard could not
  finish. A rule whose head occurs nowhere in the line now has no match, so
  a line of pure prefixes no longer reaches the engine and is decided in
  0.02 s; a secret command at the end of such a line is still refused
  (issue #360).

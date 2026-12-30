- A separator such as `|`, `;`, `&` or `(`, or a `then`, `do` or `else`,
  inside a quoted word no longer reads as the start of a command, so
  `grep -E "a|env"` is not refused as a dump of the environment any more.
  A `$( )` inside double quotes still counts, and a command whose quotes
  Bash and PowerShell read differently, or that holds a heredoc, is read as
  before (issue #408).

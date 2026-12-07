- A `NAME=value` prefix no longer hides the command after it when its value
  holds a space inside quotes, `${ }`, `( )`, `$' '`, a `$( )` with up to
  two levels of parentheses, or after a backslash: `X="a b" gh auth token`,
  `MSG='hello world' doppler secrets`, `X=${Y:-a b} gh auth token`,
  `X=(a b) gh auth token` and `env X="a b"` are refused now. A redirect glued
  to the value is read too. A value that holds more than 16 of `{`, `${ }`,
  `( )`, a backtick, a redirect, a `$` keyfence cannot read or an escaped
  `;&|()<>` is refused with its own reason. A long line of assignments is
  decided quickly again: `;X=a` repeated 20000 times took 33 s before
  (issue #351).

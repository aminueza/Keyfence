- A command that repeats a wrapper and its option, such as `sudo -n` 4000
  times, is decided in a fraction of a second. Before, the time doubled with
  each repeat: 20 of them took 3 s, and `"sudo -n sudo -n ls; " * 64` ran
  for minutes. The option of a `sudo`, `xargs`, `nohup`, `time`, `nice` or
  `exec` could read the next word as its value or as the next wrapper, and
  both readings led to the same place. Now a word that the next wrapper
  reads in the same way is read only as that wrapper, and a value that ends
  in `;`, `&`, `|`, `(`, a backtick, `{`, `then`, `do` or `else` continues
  the chain only with another option, because the command after it is read
  from that separator. For the same reason, the chain of those six wrappers
  stops at the end of a line unless an option follows. The same commands are refused as before, and
  ordinary scripts of many lines stay allowed (issue #352).

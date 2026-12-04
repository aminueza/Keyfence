- A command that repeats a wrapper and its option, such as `sudo -n` 4000
  times, is decided in a fraction of a second. Before, the time doubled with
  each repeat: 20 of them took 3 s, and `"sudo -n sudo -n ls; " * 64` ran
  for minutes. The option of a `sudo`, `xargs`, `nohup`, `time`, `nice` or
  `exec` can take the next word as its value or leave it as the next
  wrapper, and keyfence tries both readings, each of which reads the rest of
  the command again. A command whose readings would read more than 2097152
  characters in all is now refused with its own reason before any reading
  starts; every other command is read as before (issue #352).

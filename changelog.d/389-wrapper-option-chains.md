- A chain of wrappers where the word after an option of `sudo`, `xargs`,
  `nohup`, `time`, `nice` or `exec` has options of its own, such as
  `sudo -n env -u X` or `xargs -0 -n stdbuf -o L`, or is a `NAME=value` with
  `$( )`, such as `sudo -n X=$(a)`, is decided in a fraction of a second.
  Before, the time doubled with each repeat: 20 of them took about 15 s, so
  the hook ran past its 10 second timeout. The word could be read as the
  value of the option and as the next prefix, and both readings led to the
  same place. Now such a word is read only as the value when the value
  reading reaches every place the prefix reading reaches. The prefix reading
  stays where it reaches more, such as `env -S '...'`, `sh -c '...'` or a
  value with a space in it, and the word itself can still be the command.
  The same holds for `timeout`, `doas`, `stdbuf`, `command`, `builtin`,
  `eval`, `sh -c` and `aws-vault exec` after an option, and for the options
  after a redirect. Every decision is the same as before. The hook also
  compiles the pattern of a rule only when a command first needs that rule,
  so it starts no slower than before for a plain command such as `ls -la`
  (issue #389).

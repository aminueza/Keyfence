- `keyfence exec` no longer kills the command with SIGKILL when it gets a
  SIGTERM or SIGHUP while the command runs. A signal sent to the whole
  process group is left to the command, which already got it, and a signal
  sent to keyfence alone is passed on to the command once. In both cases
  keyfence waits for the command to finish its cleanup, then stops the proxy,
  removes the env vault and exits with the command's own code (`128 + N` when
  the signal ended it). A signal that arrives before the command starts still
  stops keyfence at once (issue #281).

- More command wrappers no longer hide a secret command: `env`, `timeout`,
  `doas`, `stdbuf` and `aws-vault exec` are accepted in front of the commands
  the hook watches, with the options those wrappers take and, for
  `aws-vault exec`, up to 16 words before its `--`. `op item get` is refused
  with `OP_FORMAT=json` in the command too, as it is with `--format json`
  (issue #287).

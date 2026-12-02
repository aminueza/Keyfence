- A command wrapper is read with its end-of-options word and with a path in
  front of it, so `env -- gh auth token`, `env --split-string="gh auth token"`,
  `timeout 5 -- gh auth token`, `timeout -- 5 gh auth token`,
  `doas -- gh auth token`, `stdbuf -oL -- gh auth token`,
  `/usr/bin/env gh auth token`, `/usr/bin/sudo gh auth token` and
  `/bin/sh -c "gh auth token"` are refused now, as the same command without
  `--` or without the path already was (issue #346). The path is read in front
  of the first wrapper word, so `sudo /usr/bin/env gh auth token` still
  passes.

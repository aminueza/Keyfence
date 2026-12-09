- The config loader now rejects an option it does not know instead of
  ignoring it: `mod: block` in `config.yaml` stops with an error naming
  the option, where before the mode stayed `redact` in silence. Unknown
  keys inside `scan` are rejected the same way.

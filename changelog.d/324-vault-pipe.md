- The vault check also offers the pieces around a `|`, so a registered secret
  next to a pipe with no space, as in `echo <secret>|base64` or
  `pw=<secret>|grep x`, is found and redacted.

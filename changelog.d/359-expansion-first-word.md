- A command whose first word is an expansion no longer hides the command
  behind it: `$EMPTY gh auth token`, `${EMPTY} doppler secrets`,
  `$(true) gh auth token`, `${EMPTY}gh auth token`, `"$G" auth token`,
  `` `echo gh` auth token ``, `$EMPTY /usr/bin/gh auth token` and
  `G=gh; $G auth token` are refused now. Two expansions run together read
  as one word, so `${E}${E} gh auth token` and `$E sudo $E gh auth token`
  are refused too. A `NAME=value` word in the same command says what its
  expansion is, so `D=doppler; $D secrets` and
  `O=op; $O read -n op://v/i/f` are refused. A wrapper that carries
  options behind an expansion, `$E sudo -u root gh auth token`, is not
  read yet. `$EDITOR notes.md`, `$PYTHON -m pytest`, `$KUBECTL get pods`,
  `$CLI read`, `$EDITOR secrets` and `$GIT config user.email` still pass,
  and so does a command that prints no secret value behind the expansion:
  `$EMPTY doppler secrets --only-names` and `$EMPTY gh auth status`
  (issue #359).

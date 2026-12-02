- Six rules of the Bash hook no longer scan a long command again from every
  command start, which could hold the hook past its 10 second timeout. They
  looked for a flag or a variable after a command word and read on to the end
  of the line, so the time grew with the square of the length: `"(echo " *
  32000` took 16 s and `"echo do " * 60000` took 75 s. Each one now reads each
  command on the line once, so those two take 0.11 s and 0.27 s (issue #291).

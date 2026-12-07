- A Bash command with many empty lines no longer holds the hook past its
  10 second timeout. The rules that look for a secret command or an
  environment dump read the blanks after a command start across line breaks,
  from every line, so the time grew with the square of the number of lines:
  4000 empty lines took 9 s, and 4000 lines with one space took 18 s. The
  blanks after a command start now stay on its line, and the next line is
  still read from its own start, so both take under 0.05 s (issue #355).

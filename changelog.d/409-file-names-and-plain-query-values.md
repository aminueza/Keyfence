- The entropy check no longer masks an ordinary file name: a token made of
  words joined by `-`, `_` or `.` that ends in a file extension, such as
  the name of a model file. A random run of characters with no separator
  before the extension is still checked. The URL query check no longer
  masks a value made only of lowercase words joined by hyphens or
  underscores, such as the author in a Hugging Face search URL. The model
  saw a placeholder instead and retyped it as a path (issue #409).

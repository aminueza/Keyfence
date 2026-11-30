- A placeholder split across WebSocket frames is restored. A realtime server
  sends small deltas, so a 21-character `<<SECRET_id>>` token often spans two
  or more frames, and the client got the pieces of the token instead of the
  value, which it then wrote into a file or a command. The frames of one
  connection now go through one restorer, the same one the SSE path uses, so
  a token cut at a frame boundary is released in the frame that completes it.
  A frame is cut rather than held back, so a frame that ends with the start of
  a placeholder and is the last one for that field loses those characters,
  and only the `.done` frame carries them (issue #240).

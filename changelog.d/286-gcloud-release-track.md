- A gcloud release track word no longer hides a secret command. `gcloud beta
  secrets versions access` and `gcloud alpha auth print-access-token` are
  refused now, as they are without the track word (issue #286).

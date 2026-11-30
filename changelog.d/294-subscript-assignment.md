- A secret set through a subscript is caught: `app.config['SECRET_KEY'] =
  '...'`, `os.environ['DB_PASSWORD'] = '...'`, `ENV["API_TOKEN"] = "..."` and
  `settings["password"] = "..."` had a `]` between the name and the `=`, so a
  value the vault does not hold and that is too short for the entropy check
  passed. A subscript whose key is a variable, as in `sessions[token] =
  'authenticated'`, is still not flagged, because the name says nothing about
  the value (issue #294).

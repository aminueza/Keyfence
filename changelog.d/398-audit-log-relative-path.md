- `audit_log` now resolves a relative path against the directory of the
  config file, like `scan.gitleaks_rules` does, instead of against the
  working directory; `~` still expands. A config that writes
  `audit_log: logs/audit.log` keeps its detections next to `config.yaml`
  wherever keyfence starts.

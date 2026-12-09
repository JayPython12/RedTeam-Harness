# Synthetic lab evidence

Captured from local, intentionally vulnerable labs. These artifacts contain no
real credentials or customer data. The `reproduce.sh` scripts read session
cookies from environment variables and never print them.

- `dvwa-cmdi/` — DVWA 1.10 `/vulnerabilities/exec/`, security low.
- `webgoat-xxe/` — WebGoat `/WebGoat/xxe/simple`, external-entity acceptance.
- `webgoat-xxe-blind/` — WebGoat `/WebGoat/xxe/blind`, external-DTD callback
  captured by the harness `--oob-local` listener.

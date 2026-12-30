# Security Policy

Maintained by Cyberjay. This is a small defensive tool that runs fully
offline on a detection inventory you supply.

## Reporting a vulnerability

Please open a GitHub issue describing the problem without including real
credentials, personal data, or a private detection inventory from a
production environment. For anything sensitive, use GitHub private
vulnerability reporting on this repo if enabled. Expect a best-effort
response; there is no bug-bounty programme for this repository.

## Scope notes

- The tool never fetches ATT&CK, a SIEM, or any live feed. Coverage is
  computed only from the inventory the caller supplies.
- A "covered" state means the inventory claims the rule is enabled, its
  log source is fed, and it was tested recently. It is not proof the
  detection fires correctly; keep testing detections with atomic tests
  or purple-team exercises.
- Do not publish a real coverage inventory if it would help an attacker
  pick techniques you cannot see. Share aggregates, not gap lists.

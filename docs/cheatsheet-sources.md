# Cheatsheet sources

Payloads and wordlists are curated from public sources; no scanner code was
copied.

| Source | License | Used for |
|---|---|---|
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | MIT | selected SQLi/XSS/SSRF/LFI payload patterns |
| [SecLists](https://github.com/danielmiessler/SecLists) | MIT | API endpoint wordlist (`Discovery/Web-Content/api/api-endpoints.txt`) |
| [EdOverflow/bugbounty-cheatsheet](https://github.com/EdOverflow/bugbounty-cheatsheet) | CC-BY-SA-4.0 | methodology reference only |
| Brute XSS Cheat Sheet (Brute Logic, 2021) | copyrighted reference | injection-context taxonomy and short XSS vectors; not bundled wholesale |
| RCE Vulnerability Checklist (attached PDF) | reference | nine RCE classes and escalation mapping; links not bundled |

The harness keeps its own test oracles and confirmation logic; a payload from a
cheatsheet is never treated as a finding by itself.

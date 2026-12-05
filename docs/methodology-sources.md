# Methodology sources

Crawled on 2026-12-02 from GitHub. Stars are approximate at crawl time. We
extracted **methodology, checklists and public identifiers**; no source code
from these projects is copied into the harness.

| Repository | Stars | License | What we adopted |
|---|---:|---|---|
| [OWASP/wstg](https://github.com/OWASP/wstg) | 10.6k | CC-BY-SA-4.0 | WSTG scenario IDs per finding class (`WSTG-ATHZ`, `WSTG-INPV`, ...) |
| [OWASP/API-Security](https://github.com/OWASP/API-Security) | 2.4k | CC-BY-SA-4.0 | OWASP API Top 10 (2023) coverage map and report table |
| [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | 0.7k | Apache-2.0 | ATT&CK technique/tactic IDs attached to every finding |
| [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) | 13.0k | MIT | One reproducible behavioural test per technique (our verify suites) |
| [mitre/caldera](https://github.com/mitre/caldera) | 7.6k | Apache-2.0 | Phase-ordered adversary playbooks (`playbooks/*.yaml`) |
| [swisskyrepo/PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | 83.1k | MIT | SQLi/XSS/SSRF payload patterns (already integrated) |
| [danielmiessler/SecLists](https://github.com/danielmiessler/SecLists) | 75.1k | MIT | API endpoint wordlist (already integrated) |
| [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | 13.5k | MIT | Detection-first template structure; candidate vs confirmed separation |
| [carlospolop/hacktricks](https://github.com/carlospolop/hacktricks) | 12.9k | CC-BY-SA-4.0 | Checklist coverage for authz, injection, cloud metadata, privesc hand-off |
| [edoverflow/bugbounty-cheatsheet](https://github.com/edoverflow/bugbounty-cheatsheet) | 6.6k | CC-BY-SA-4.0 | Bug-bounty reporting and evidence expectations |
| [0xJs/RedTeaming_CheatSheet](https://github.com/0xJs/RedTeaming_CheatSheet) | 1.6k | AGPL-3.0 | Phase ordering only; no code copied |
| [SpecterOps/BloodHound](https://github.com/SpecterOps/BloodHound) | 3.6k | Apache-2.0 | Attack-path thinking: identity -> resource edges become BOLA/IDOR paths |
| [dirkjanm/ROADtools](https://github.com/dirkjanm/ROADtools) | 2.8k | MIT | Cloud identity enumeration checklist (future adapter) |
| [fortra/impacket](https://github.com/fortra/impacket) | 16.3k | Apache-2.0 | Protocol-level AD testing ideas; out of current web/API scope |
| [GTFOBins/GTFOBins.github.io](https://github.com/GTFOBins/GTFOBins.github.io) | 13.9k | AGPL-3.0 | Post-RCE privesc hand-off checklist only |
| [LOLBAS-Project/LOLBAS](https://github.com/LOLBAS-Project/LOLBAS) | 9.0k | AGPL-3.0 | Post-RCE living-off-the-land hand-off checklist only |
| [carlospolop/PEASS-ng](https://github.com/carlospolop/PEASS-ng) | 20.9k | GPL-2.0 | Privesc enumeration checklist; not bundled |
| [rebootuser/LinEnum](https://github.com/rebootuser/LinEnum) | 8.1k | MIT | Linux enumeration checklist; not bundled |
| [samratashok/nishang](https://github.com/samratashok/nishang) | 10.2k | GPL-3.0 | Post-exploitation ideas only; no scripts bundled |
| [BC-SECURITY/Empire](https://github.com/BC-SECURITY/Empire) | 5.4k | BSD-3-Clause | Agent/session model informing signed-action replay tests |
| [SagarBiswas-MultiHAT/The-BlackHAT-roadmap](https://github.com/SagarBiswas-MultiHAT/The-BlackHAT-roadmap) | n/a | MIT (code) / CC-BY-SA-4.0 (docs) | Engagement scoping/ROE checklist structure and a coverage cross-check (`docs/engagement-roe.md`) |

## What changed in the harness

1. **ATT&CK annotation** - `knowledge.py` maps every finding class to one or
   more techniques (e.g. BOLA -> `T1190`, JWT forgery -> `T1550.001`, web shell
   upload -> `T1505.003`).
2. **OWASP API Top 10 coverage** - `methodology.py` maps modules and classes to
   API1-API10 and the report shows `finding` / `tested` / `not tested`.
3. **Phase-ordered playbooks** - `playbooks/*.yaml` encode PTES-style phases
   (recon -> auth -> access control -> injection -> logic -> infra -> cloud).
   `--playbook playbooks/web-api.yaml` sets module order.
4. **Candidate vs confirmed discipline** - kept from nuclei-templates: a
   version match or WAF bypass is a candidate until an oracle/PoC proves it.

## Round 2: identity paths and cloud depth

| Source | Adopted |
|---|---|
| BloodHound | directed identity -> group -> role graph; shortest path from owned principal to Domain Admins |
| ROADtools | read-only Entra/Graph inventory: users, groups, applications, service principals, role assignments, guest policy |
| Impacket | protocol/AD concepts only; no code bundled |
| Atomic Red Team | each suite remains a reproducible behavioural test |

New components:

- `attack_graph.py` - builds a directed graph from findings, adds explicitly
  labelled connector edges, finds paths to credentials/hosts/roles/resources.
- `bloodhound_ingest.py` - offline SharpHound JSON ingest; emits the external
  graph format consumed by `--graph-input`.
- `modules/cloud_identity.py` - GET-only Microsoft Graph identity inventory.

## Round 3: agent-harness run artifacts

| Source | License | Adopted |
|---|---|---|
| [usestrix/strix](https://github.com/usestrix/strix) | Apache-2.0 | run-scoped threat model, coverage outcomes, test-object registry/cleanup, skills taxonomy |
| [BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon) | Apache-2.0 | objective-based planning, knowledge-graph attack chains, MCP/coding-agent integration ideas |

New components:

- `threat_model.py` — attacker profiles, trust boundaries, attack surface,
  severity calibration, written as a report artifact.
- `ledger.py` — identifiers created on the target, JSON/CSV export, cleanup
  status, secret filtering.
- report sections for both, alongside the existing attack-path and RCE maps.

No source code was copied; the Apache-2.0 projects were used for architecture
and artifact design only.

## Round 4: engagement discipline

| Source | License | Adopted |
|---|---|---|
| [SagarBiswas-MultiHAT/The-BlackHAT-roadmap](https://github.com/SagarBiswas-MultiHAT/The-BlackHAT-roadmap) | MIT (code) / CC-BY-SA-4.0 (docs) | pre-engagement questionnaire, ROE, report/debrief/re-test checklist structure |

New components:

- `docs/engagement-roe.md` — authorization, technical scope, data handling,
  detection/escalation, stop conditions, close-out and re-test checklist.
- `docs/blackhat-roadmap-review.md` — what the curriculum covers, overlap with
  the module registry, and what was deliberately not adopted.

The roadmap is a curriculum, not a scanner. Only its engagement/checklist
structure was adapted; no text or payload was copied, and its physical/social
engineering and implant material was excluded. See the review for the mapping.

## License discipline

AGPL/GPL projects are referenced for **ideas and checklists only**. MIT and
Apache-2.0 material is used for payload strings, identifiers and structural
ideas with attribution in this file. Nothing is vendored.

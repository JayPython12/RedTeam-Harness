# RedCat — curated adoption

This directory contains a **small, relevant slice** of the
[aels/redcat](https://github.com/aels/redcat) skill library. It is not the full
1,687-skill collection and it is **not auto-loaded**. Read one skill or
checklist at a time, when the router names it.

## What is here

| Kind | Count | Meaning |
|---|---|---|
| Copied skills | 10 | MIT or Apache-2.0, copied verbatim with `SOURCE.md` and the upstream license text |
| Reference skills | 10 | AGPL-3.0, no-license, unavailable-license upstream, or deliberately kept as a reference for size (MIT methodology); **not copied**. Our own distilled checklist is used instead |
| Checklists | 9 | Our own hypotheses/checks/evidence guidance, grouped by domain |
| License texts | 6 | Upstream MIT/Apache texts for the copied skills |

`selected.tsv` is the source of truth. Columns:

```text
slug  title  source_skill  repo  source_url  license  adoption
module  triggers  local_path  checklist
```

- `adoption=copied` -> `copied/<slug>/SKILL.md` exists.
- `adoption=reference` -> `local_path=-`; use `checklist` instead.
- `module` maps the skill to one or more `harness.py` modules.

## Routing

The router scores `triggers`, slug/title words, and module names against a hint
and returns at most two entries:

```bash
python3 skills/redcat/route.py --hint "GraphQL BOLA on mutations"
python3 skills/redcat/route.py --hint "SSRF to cloud metadata" --json
```

If nothing matches, it prints `route: none-of-the-above` and points at
`checklists/reporting.md` and `docs/methodology-sources.md`.

## Licensing policy

- **MIT / Apache-2.0** skills are copied verbatim. Each has a `SOURCE.md` and
  the upstream license text under `licenses/`.
- **AGPL-3.0** skills are **not copied**. They are listed as references and
  replaced by our own distilled checklist.
- **No-license / unavailable-license** skills are **not copied**. Same
  reference + checklist rule.
- Do not add a new copied skill unless its license is MIT, Apache-2.0, BSD, or
  similarly permissive and the license text is included.

## Adding a skill

1. Check `library/LICENSES.tsv` in the RedCat clone (or the upstream repo).
2. If permissive, copy `SKILL.md` to `copied/<slug>/`, add `SOURCE.md`, copy the
   license text to `licenses/`, and add a row to `selected.tsv`.
3. If not permissive, add a `reference` row and write/refresh a distilled
   checklist under `checklists/`.
4. Run:

```bash
python3 verify_redcat_adoption.py
```

It checks the TSV, local paths, licenses, module names, and the router.

## Selected sources

Copied MIT/Apache:

- `uphiago/recon-skills` — auth bypass, ATO, race, content enum, targeted recon
- `mukul975/Anthropic-Cybersecurity-Skills` — broken access control
- `aloc999/ExploitNinja` — subdomain takeover
- `transilienceai/communitytools` — client-side overview
- `elementalsouls/Claude-BugHunter` — CSRF
- `trilwu/secskills` — JWT

Referenced only (checklists):

- `vasanth15-hts/offensive-security-skills` — API security
- `H-mmer/pentest-agents` — business logic
- `bpnrockstar/UnifiedBugHunter` — rate limits, cloud misconfig
- `razor-ai/openhunt` — GraphQL, OAuth, SSRF, CORS, clickjacking
- `disciple-zarrin/Claude-Red` — file upload
- `shuvonsec/claude-bug-bounty` — methodology/reporting

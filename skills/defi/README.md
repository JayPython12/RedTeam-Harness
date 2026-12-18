# DeFi incident skills (2025-2026)

Distilled playbooks generated from public incident metadata. They are **not** auto-loaded; open the one that matches the target's surface.

| Class | Incidents | Skill |
|---|---|---|
| `reentrancy` | 5 | [reentrancy](reentrancy/SKILL.md) |
| `access-control` | 34 | [access-control](access-control/SKILL.md) |
| `oracle-price-manipulation` | 33 | [oracle-price-manipulation](oracle-price-manipulation/SKILL.md) |
| `flashloan` | 26 | [flashloan](flashloan/SKILL.md) |
| `donation-inflation` | 11 | [donation-inflation](donation-inflation/SKILL.md) |
| `rounding-precision` | 14 | [rounding-precision](rounding-precision/SKILL.md) |
| `signature-replay` | 5 | [signature-replay](signature-replay/SKILL.md) |
| `arbitrary-call` | 17 | [arbitrary-call](arbitrary-call/SKILL.md) |
| `delegatecall` | 8 | [delegatecall](delegatecall/SKILL.md) |
| `business-logic` | 160 | [business-logic](business-logic/SKILL.md) |
| `unchecked-input` | 19 | [unchecked-input](unchecked-input/SKILL.md) |
| `mev-sandwich` | 4 | [mev-sandwich](mev-sandwich/SKILL.md) |
| `governance` | 6 | [governance](governance/SKILL.md) |
| `initialization` | 1 | [initialization](initialization/SKILL.md) |
| `bridge` | 7 | [bridge](bridge/SKILL.md) |
| `private-key` | 5 | [private-key](private-key/SKILL.md) |
| `token-mechanics` | 14 | [token-mechanics](token-mechanics/SKILL.md) |
| `liquidation-bad-debt` | 21 | [liquidation-bad-debt](liquidation-bad-debt/SKILL.md) |
| `slippage` | 6 | [slippage](slippage/SKILL.md) |
| `dos` | 19 | [dos](dos/SKILL.md) |

Total incidents: **292**  
Classes: **20**  
Sources: see `knowledge/defi_training/SOURCES.md`.

## Field lessons

Hand-authored checklists distilled from authorized engagements (not part of the incident corpus):

- [offchain-auth](offchain-auth/SKILL.md) - client-supplied digest/signature replay, unauthenticated control/fork APIs, public-JS RPC key exposure and Origin bypass, REST/WS auth parity and object query-parameter BOLA.

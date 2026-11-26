# TE.TE Desync — testnet.ticko.xyz

**Severity:** HIGH
**Confirmed:** 2026-11-26 (two independent probe runs)
**Repro:** deterministic — see probe_output.txt

## Signal

Malformed `Transfer-Encoding : chunked` (space before colon) is parsed
differently by two hops. The smuggled `GET` is processed as a second
request on the same connection.

    benign         : HTTP/1.1 301                  (~1042 bytes)
    smuggle /trade : HTTP/1.1 301 + HTTP/1.1 200   (~20197 bytes)
    smuggle /404   : HTTP/1.1 301 + HTTP/1.1 404   (~18130 bytes)

The second response's status tracks the smuggled path. That is proof the
inner GET was parsed and served — not reflection, not a header rejection.

## Repro

    cd ~/redteam-harness-work/redteam-harness
    python3 output/desync_repro/probe.py

#!/usr/bin/env python3
"""defi_incidents.py - turn public DeFi incident/PoC repositories into a
structured, *metadata-only* training corpus for the harness.

Why metadata only
-----------------
Two of the three upstream repositories do not declare a licence. We therefore
extract facts (date, protocol, chain, loss, vulnerability class, source path,
commit and URL) and write our own distilled notes. No upstream Solidity or
Markdown is copied into this repository.

Sources (filtered to 2025-2026 by default):
  * Zero-Defense-Labs/DeFiHackLabs      - src/test/YYYY-MM/*_exp.sol
  * kismp123/DeFi-Security-Incident     - YYYY/*.md
  * BenBktech/learn-evm-attacks (MIT)   - README index -> test/<Class>/<Protocol>/

The parser is deliberately conservative: unknown/undated entries are skipped
rather than guessed.
"""
from __future__ import annotations

import hashlib
import os
import re
from collections import Counter, defaultdict
from datetime import date

# ---------------------------------------------------------------------------
# Canonical classes
# ---------------------------------------------------------------------------

CLASS_ORDER = [
    "reentrancy",
    "access-control",
    "oracle-price-manipulation",
    "flashloan",
    "donation-inflation",
    "rounding-precision",
    "signature-replay",
    "arbitrary-call",
    "delegatecall",
    "business-logic",
    "unchecked-input",
    "mev-sandwich",
    "governance",
    "initialization",
    "bridge",
    "private-key",
    "token-mechanics",
    "liquidation-bad-debt",
    "slippage",
    "dos",
    "upgrade-proxy",
]

# (regex, canonical class).  First match wins for a keyword, but every class
# found is kept, because real incidents are usually multi-class.
CLASS_PATTERNS = [
    (r"reentr|read.?only reentr|side.?entrance|transfer.?hook|erc777|erc667|erc1155", "reentrancy"),
    (r"access.?control|missing.?access|owner|ownership|auth(?:entication|orization)?|permission|public.?init|uninitiali[sz]ed", "access-control"),
    (r"oracle|price.?manip|price.?feed|twap|spot.?price|slot0|getreserves|price.?dependency|dex.?pair", "oracle-price-manipulation"),
    (r"flash.?loan|flashloan|flash.?swap|dodo|balancer.?flash|callback", "flashloan"),
    (r"share.?price|inflat|empty.?market|donat|first.?deposit|virtual.?share|dead.?share", "donation-inflation"),
    (r"round|precision|decimal|unit.?mismatch|arithmetic|truncat|overflow|underflow", "rounding-precision"),
    (r"signature|permit|ecrecover|replay|nonce|malleab|eip.?712|eip.?2612", "signature-replay"),
    (r"arbitrary.?call|arbitrary.?input|calldata|unchecked.?interaction|call.?route|multicall|unverified.?input", "arbitrary-call"),
    (r"delegatecall|proxy|uups|implementation|storage.?collision|upgrade", "delegatecall"),
    (r"governance|proposal|vote|timelock|dao", "governance"),
    (r"sandwich|mev|front.?run|back.?run", "mev-sandwich"),
    (r"bridge|cross.?chain|layerzero|wormhole|nomad|multichain|message", "bridge"),
    (r"private.?key|compromised.?key|leaked.?key", "private-key"),
    (r"fee.?on.?transfer|transfer.?fee|rebasing|tax|token.?mechanic|approval|allowance", "token-mechanics"),
    (r"liquidat|bad.?debt|health.?factor|collateral", "liquidation-bad-debt"),
    (r"slippage|min.?out|minamount|minimum.?out", "slippage"),
    (r"\bdos\b|grief|revert|lock|stuck", "dos"),
    (r"business.?logic|logic.?flaw|migration|workflow|accounting|fee.?calculation|dividend|reward", "business-logic"),
    (r"input.?valid|validate|unchecked|bounds|typo|parameter", "unchecked-input"),
]

# Raw source labels that should be trusted before fuzzy keyword matching.
RAW_LABEL_MAP = {
    "reentrancy": "reentrancy",
    "accesscontrol": "access-control",
    "access_control": "access-control",
    "missingaccesscontrol": "access-control",
    "priceoraclemanipulation": "oracle-price-manipulation",
    "pricemanipulation": "oracle-price-manipulation",
    "flashloanpricemanipulation": "oracle-price-manipulation",
    "flashloanlpfeeexploit": "flashloan",
    "flashloan": "flashloan",
    "flashloanborrow": "flashloan",
    "flashloancallback": "flashloan",
    "flashloanbondaccumulation": "flashloan",
    "sharepriceinflation": "donation-inflation",
    "donation": "donation-inflation",
    "emptyMarketRounding": "rounding-precision",
    "precisionloss": "rounding-precision",
    "rounding": "rounding-precision",
    "arbitrarycall": "arbitrary-call",
    "arbitrarycallroute": "arbitrary-call",
    "unverifiedinput": "unchecked-input",
    "businesslogic": "business-logic",
    "mevsandwich": "mev-sandwich",
    "mev": "mev-sandwich",
    "governanceattack": "governance",
    "permit": "signature-replay",
    "signature": "signature-replay",
    "bridge": "bridge",
    "privatekeycompromise": "private-key",
    "transferfeeloop": "token-mechanics",
    "transferfeemanipulation": "token-mechanics",
    "liquidation": "liquidation-bad-debt",
    "slippage": "slippage",
    "initialization": "initialization",
    "uninitialized": "initialization",
    "uninitializedproxy": "initialization",
    "unprotectedswap": "access-control",
    "unprotected": "access-control",
    "liquiditymanipulation": "oracle-price-manipulation",
    "insufficientinputvalidation": "unchecked-input",
    "accountingerror": "business-logic",
    "rewardcalculationflaw": "business-logic",
    "doubleskim": "business-logic",
    "erc6492signaturebypass": "signature-replay",
    "safewalletcompromise": "private-key",
    "chainedflashloantimelockbypass": "flashloan",
    "nftcollateralovervaluation": "oracle-price-manipulation",
    "poolcreationfrontrun": "mev-sandwich",
    "profitfeeswapmanipulation": "oracle-price-manipulation",
    "roundfinishmanipulation": "business-logic",
    "tokenrewardmanipulation": "business-logic",
    "flashloanjoinexit": "flashloan",
    "claimreferralreentrancy": "reentrancy",
}

MONTHS = {m.lower(): i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
# Common variants in the learn-evm-attacks index.
MONTHS.update({"sept": 9, "sep.": 9, "sept.": 9})

CHAIN_CODES = {
    "eth": "ethereum", "ethereum": "ethereum", "bsc": "bsc", "bnb": "bsc",
    "arb": "arbitrum", "arbitrum": "arbitrum", "op": "optimism",
    "optimism": "optimism", "base": "base", "poly": "polygon",
    "polygon": "polygon", "avax": "avalanche", "avalanche": "avalanche",
    "ftm": "fantom", "fantom": "fantom", "sol": "solana", "solana": "solana",
    "xrp": "ripple", "tron": "tron", "ton": "ton", "sui": "sui",
    "linea": "linea", "scroll": "scroll", "zksync": "zksync",
    "blast": "blast", "manta": "manta", "mantle": "mantle", "celo": "celo",
    "gnosis": "gnosis", "moonbeam": "moonbeam", "aurora": "aurora",
    "cronos": "cronos", "kava": "kava", "metis": "metis",
}


def classify(*parts: str) -> list[str]:
    """Return canonical classes for a free-text label/path/title."""
    text = " ".join(p for p in parts if p).lower()
    found: list[str] = []
    for raw, cls in RAW_LABEL_MAP.items():
        if raw.lower() in text and cls not in found:
            found.append(cls)
    for pat, cls in CLASS_PATTERNS:
        if re.search(pat, text) and cls not in found:
            found.append(cls)
    return [c for c in CLASS_ORDER if c in found]


def _chain(raw: str | None) -> str | None:
    if not raw:
        return None
    tok = re.sub(r"\([^)]*\)", " ", raw).strip().lower().replace("_", " ")
    tok = re.sub(r"\s+", " ", tok).strip()
    first = tok.split(" ")[0] if tok else tok
    first = first.strip(" ,.;:()[]")
    aliases = {
        "mainnet": "ethereum", "ethereum": "ethereum", "eth": "ethereum",
        "bnb": "bsc", "binance": "bsc", "bsc": "bsc",
        "arb": "arbitrum", "arbitrum": "arbitrum", "op": "optimism",
        "optimism": "optimism", "poly": "polygon", "polygon": "polygon",
        "avax": "avalanche", "avalanche": "avalanche",
    }
    return aliases.get(first, first)


def _loss_usd(text: str | None) -> float | None:
    """Best-effort USD loss parsing.

    Prefer an explicit `$` amount (``~$41.2K`` / ``$1,000,000``); otherwise a
    number followed by a USD stable unit (``3k USD`` / ``~$28,000 USDT``).
    Native-token amounts (``12.34 ETH``) are left as ``None`` because we do not
    have a historical price here; ``loss_text`` keeps the raw string.
    """
    if not text:
        return None
    t = text.replace(",", "")
    m = re.search(r"\$\s*([0-9]+(?:\.[0-9]+)?)\s*(k|m|mm|b|bn)?", t, re.I)
    if not m:
        m = re.search(
            r"([0-9]+(?:\.[0-9]+)?)\s*(k|m|mm|b|bn)?\s*(?:usd|usdt|usdc|dai)\b",
            t, re.I)
    if not m:
        return None
    value = float(m.group(1))
    unit = (m.group(2) or "").lower()
    factor = {"k": 1e3, "m": 1e6, "mm": 1e6, "b": 1e9, "bn": 1e9}.get(unit, 1.0)
    return round(value * factor, 2)


def _year_ok(d: date | None, since: int, until: int) -> bool:
    return d is not None and since <= d.year <= until


def _record(**kw) -> dict:
    base = {
        "id": None, "source": None, "source_license": None,
        "source_commit": None, "source_path": None, "source_url": None,
        "date": None, "year": None, "protocol": None, "chain": None,
        "loss_usd": None, "loss_text": None, "raw_type": None,
        "classes": [], "title": None, "summary": None, "evidence": {},
    }
    base.update({k: v for k, v in kw.items() if v is not None})
    return base


def _commit(repo_dir: str) -> str | None:
    """Read .git/HEAD without shelling out (shallow clones are fine)."""
    head = os.path.join(repo_dir, ".git", "HEAD")
    try:
        ref = open(head).read().strip()
    except OSError:
        return None
    if ref.startswith("ref: "):
        ref_path = os.path.join(repo_dir, ".git", ref[5:])
        try:
            return open(ref_path).read().strip()
        except OSError:
            return None
    return ref or None


def _blob_url(repo: str, commit: str | None, path: str) -> str:
    ref = commit or "HEAD"
    return f"https://github.com/{repo}/blob/{ref}/{path.lstrip('/')}"


# ---------------------------------------------------------------------------
# DeFi-Security-Incident (metadata only; repo has no licence)
# ---------------------------------------------------------------------------

_DSI_FILE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})_(?P<protocol>[^_]+)_(?P<raw>.+?)"
    r"(?:_(?P<chain>[A-Z]{2,6}))?\.md$")
_DSI_ROW = re.compile(r"^\|\s*\*\*(?P<k>[^*]+)\*\*\s*\|\s*(?P<v>.*?)\s*\|\s*$")


def parse_dsi(repo_dir: str, since: int = 2025, until: int = 2026) -> list[dict]:
    commit = _commit(repo_dir)
    out: list[dict] = []
    for year in range(since, until + 1):
        ydir = os.path.join(repo_dir, str(year))
        if not os.path.isdir(ydir):
            continue
        for name in sorted(os.listdir(ydir)):
            if not name.endswith(".md"):
                continue
            m = _DSI_FILE.match(name)
            if not m:
                continue
            try:
                d = date.fromisoformat(m.group("date"))
            except ValueError:
                continue
            if not _year_ok(d, since, until):
                continue
            raw = m.group("raw")
            # Strip a trailing chain token from raw when the regex was greedy.
            chain = _chain(m.group("chain"))
            header: dict[str, str] = {}
            try:
                text = open(os.path.join(ydir, name), encoding="utf-8",
                            errors="ignore").read()
            except OSError:
                text = ""
            for line in text.splitlines():
                rm = _DSI_ROW.match(line)
                if rm:
                    header[rm.group("k").strip().lower()] = rm.group("v").strip()
            chain = _chain(header.get("chain")) or chain
            loss_text = header.get("loss")
            rel = f"{year}/{name}"
            classes = classify(raw, header.get("root cause", ""),
                               header.get("title", ""), name)
            if not classes:
                classes = ["business-logic"]
            out.append(_record(
                id="dsi-" + hashlib.sha1(rel.encode()).hexdigest()[:12],
                source="DeFi-Security-Incident",
                source_license="NOASSERTION",
                source_commit=commit,
                source_path=rel,
                source_url=_blob_url("kismp123/DeFi-Security-Incident", commit, rel),
                date=d.isoformat(), year=d.year,
                protocol=header.get("protocol") or m.group("protocol"),
                chain=chain,
                loss_usd=_loss_usd(loss_text), loss_text=loss_text,
                raw_type=raw,
                classes=classes,
                title=f"{header.get('protocol') or m.group('protocol')} - {raw}",
                summary=(f"{header.get('protocol') or m.group('protocol')} "
                         f"({chain or 'unknown chain'}) lost "
                         f"{loss_text or 'an undisclosed amount'} to "
                         f"{', '.join(classes)}."),
                evidence={
                    "root_cause": (header.get("root cause") or "")[:240],
                    "attacker": header.get("attacker"),
                    "attack_contract": header.get("attack contract"),
                    "vulnerable_contract": header.get("vulnerable contract"),
                    "poc_source": header.get("poc source"),
                },
            ))
    return out


# ---------------------------------------------------------------------------
# DeFiHackLabs (no licence -> metadata only)
# ---------------------------------------------------------------------------

_DHL_DIR = re.compile(r"^(?P<y>\d{4})-(?P<m>\d{2})$")
_DHL_SKIP = {"basetest.sol", "interface.sol", "tokenhelper.sol",
             "stablemath.sol"}


def parse_dhl(repo_dir: str, since: int = 2025, until: int = 2026) -> list[dict]:
    commit = _commit(repo_dir)
    test_dir = os.path.join(repo_dir, "src", "test")
    out: list[dict] = []
    if not os.path.isdir(test_dir):
        return out
    for sub in sorted(os.listdir(test_dir)):
        dm = _DHL_DIR.match(sub)
        if not dm:
            continue
        y, mo = int(dm.group("y")), int(dm.group("m"))
        if not (since <= y <= until):
            continue
        d = date(y, mo, 1)
        sdir = os.path.join(test_dir, sub)
        for name in sorted(os.listdir(sdir)):
            if not name.endswith(".sol") or name.lower() in _DHL_SKIP:
                continue
            path = os.path.join(sdir, name)
            try:
                text = open(path, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            if "testExploit" not in text and "function test" not in text:
                continue
            rel = os.path.relpath(path, repo_dir)
            protocol = re.sub(r"(?:_exp)?\.sol$", "", name, flags=re.I)
            key = {}
            for line in text.splitlines()[:60]:
                mm = re.search(r"@?KeyInfo|@?Info|Total Lost|Attacker|"
                               r"Attack Contract|Vulnerable Contract|Attack Tx",
                               line, re.I)
                if not mm:
                    continue
                km = re.match(
                    r"\s*//\s*(?:@\w+\s*-?\s*)?"
                    r"(Total Lost|Attacker|Attack Contract|Vulnerable Contract|Attack Tx)"
                    r"\s*:\s*(.*)$", line, re.I)
                if km:
                    key[km.group(1).lower()] = km.group(2).strip()
            fork = re.search(r'createSelectFork\(\s*"([^"]+)"\s*,\s*([0-9_]+)',
                             text)
            if not fork:
                fork = re.search(r'forkBlock\s*=\s*([0-9_]+)', text)
            chain = _chain(fork.group(1)) if fork and fork.lastindex and \
                fork.lastindex >= 1 else None
            block = None
            if fork:
                nums = re.findall(r"[0-9_]+", fork.group(0))
                if nums:
                    try:
                        block = int(nums[-1].replace("_", ""))
                    except ValueError:
                        block = None
            loss_text = key.get("total lost")
            classes = classify(name, " ".join(key.values()))
            if not classes:
                classes = ["business-logic"]
            out.append(_record(
                id="dhl-" + hashlib.sha1(rel.encode()).hexdigest()[:12],
                source="DeFiHackLabs",
                source_license="NOASSERTION",
                source_commit=commit,
                source_path=rel,
                source_url=_blob_url("Zero-Defense-Labs/DeFiHackLabs", commit, rel),
                date=d.isoformat(), year=y,
                protocol=protocol,
                chain=chain,
                loss_usd=_loss_usd(loss_text), loss_text=loss_text,
                raw_type=name,
                classes=classes,
                title=f"{protocol} exploit ({sub})",
                summary=(f"{protocol} ({chain or 'unknown chain'}) exploit "
                         f"reproduced in {rel}; classes: {', '.join(classes)}."),
                evidence={
                    "fork_chain": chain,
                    "fork_block": block,
                    "attack_tx": key.get("attack tx"),
                    "vulnerable_contract": key.get("vulnerable contract"),
                },
            ))
    return out


# ---------------------------------------------------------------------------
# learn-evm-attacks (MIT -> metadata only anyway, for uniformity)
# ---------------------------------------------------------------------------

_LEA_ENTRY = re.compile(r"^-\s*\[(?P<title>.+?)\]\((?P<path>/test/[^)]+)\)\s*$")


def parse_lea(repo_dir: str, since: int = 2025, until: int = 2026) -> list[dict]:
    commit = _commit(repo_dir)
    readme = os.path.join(repo_dir, "README.md")
    out: list[dict] = []
    try:
        lines = open(readme, encoding="utf-8", errors="ignore").read().splitlines()
    except OSError:
        return out
    for line in lines:
        m = _LEA_ENTRY.match(line.strip())
        if not m:
            continue
        title = m.group("title")
        ym = re.search(r"\b(" + "|".join(MONTHS) + r")\s+(\d{4})\b", title, re.I)
        if not ym:
            continue
        y = int(ym.group(2))
        if not (since <= y <= until):
            continue
        mo = MONTHS[ym.group(1).lower()]
        d = date(y, mo, 1)
        path = m.group("path").strip("/")
        parts = path.split("/")
        raw_class = parts[1] if len(parts) > 1 else ""
        protocol = re.split(r"[,–-]", title)[0].strip()
        # "1inch, Mar 2025 - (~$5MM / returned) - Calldata Crafting / ..."
        desc = ""
        if " - " in title:
            desc = title.rsplit(" - ", 1)[-1]
        loss_m = re.search(r"\(([^)]*\$[^)]*)\)", title)
        loss_text = loss_m.group(1) if loss_m else None
        classes = classify(raw_class, desc, title)
        if not classes:
            classes = ["business-logic"]
        out.append(_record(
            id="lea-" + hashlib.sha1(path.encode()).hexdigest()[:12],
            source="learn-evm-attacks",
            source_license="MIT",
            source_commit=commit,
            source_path=path,
            source_url=_blob_url("BenBktech/learn-evm-attacks", commit,
                                 "README.md"),
            date=d.isoformat(), year=y,
            protocol=protocol,
            chain=None,
            loss_usd=_loss_usd(loss_text), loss_text=loss_text,
            raw_type=raw_class,
            classes=classes,
            title=title,
            summary=(f"{protocol} ({d.isoformat()}) - {desc or raw_class}; "
                     f"classes: {', '.join(classes)}."),
            evidence={"repo_path": path, "raw_class": raw_class},
        ))
    return out


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def load_all(repos: str, since: int = 2025, until: int = 2026) -> list[dict]:
    records: list[dict] = []
    for name, fn in (
        ("DeFiHackLabs", parse_dhl),
        ("DeFi-Security-Incident", parse_dsi),
        ("learn-evm-attacks", parse_lea),
    ):
        d = os.path.join(repos, name)
        if os.path.isdir(d):
            records.extend(fn(d, since, until))
    records.sort(key=lambda r: (r.get("date") or "", r.get("source") or "",
                                r.get("id") or ""))
    return records


def aggregate(records: list[dict]) -> dict:
    by_class = Counter()
    by_source = Counter()
    by_year = Counter()
    by_chain = Counter()
    for r in records:
        for c in r.get("classes") or []:
            by_class[c] += 1
        by_source[r.get("source")] += 1
        by_year[r.get("year")] += 1
        if r.get("chain"):
            by_chain[r["chain"]] += 1
    return {
        "total": len(records),
        "by_class": dict(by_class.most_common()),
        "by_source": dict(by_source.most_common()),
        "by_year": {str(k): v for k, v in sorted(by_year.items())},
        "by_chain": dict(by_chain.most_common(20)),
        "multi_class": sum(1 for r in records if len(r.get("classes") or []) > 1),
    }


def records_for_class(records: list[dict], cls: str, limit: int = 5) -> list[dict]:
    hits = [r for r in records if cls in (r.get("classes") or [])]
    hits.sort(key=lambda r: (r.get("date") or ""), reverse=True)
    return hits[:limit]


# ---------------------------------------------------------------------------
# Distilled class guidance (our own words; no upstream text/code)
# ---------------------------------------------------------------------------

CLASS_GUIDE: dict[str, dict] = {
    "reentrancy": {
        "title": "Reentrancy and read-only reentrancy",
        "objective": "Prove that an external call lets an attacker re-enter before state is finalised, or read a half-updated pool/oracle.",
        "surfaces": "withdraw/claim/swap/liquidate, ERC777/ERC667/ERC1155 hooks, flash-loan callbacks, view functions used as oracles.",
        "signals": ["state write after `.call`/`transferFrom`/`safeTransfer`", "missing nonReentrant on a fund-moving path", "pool `getReserves`/`totalSupply` read during a callback", "callback that does not verify `initiator`"],
        "proof": "Foundry fork; attacker contract re-enters the target; assert the invariant before/after and the attacker's net profit in the fork.",
        "false_positives": "checks-effects-interactions already followed; reentrancy guard present; callback restricted to a trusted router.",
        "remediation": "CEI + nonReentrant; verify callback initiator; use a stored/oracle price instead of live balances.",
    },
    "access-control": {
        "title": "Missing or bypassable access control",
        "objective": "Find a privileged state transition reachable by an unprivileged account.",
        "surfaces": "initialize, setOracle/setFee/setImplementation, mint/burn, upgradeTo, rescue/sweep, pause/unpause.",
        "signals": ["public/external setter with no modifier", "onlyOwner on the implementation but not the proxy path", "uninitialized proxy/implementation", "role check on `tx.origin` or a caller-supplied address", "unauthenticated off-chain control/fork/threshold API; a capability URL is not authentication", "REST object lookup keyed only by a query parameter (`?user_address=`) or WebSocket channels that omit the REST Bearer check", "live RPC provider key in public JS; test anonymous use and client-spoofed Origin before calling it a finding"],
        "proof": "Call the setter from a fresh EOA on a fork; show the state change and the downstream value/fund effect.",
        "false_positives": "role granted to a timelock/multisig by design; two-step ownership; the function is intentionally permissionless.",
        "remediation": "Explicit role checks on every privileged path; initialize atomically; disable implementation initializers.",
    },
    "oracle-price-manipulation": {
        "title": "Oracle / spot-price manipulation",
        "objective": "Move the price used for mint/borrow/liquidate/redeem inside one transaction and extract value.",
        "surfaces": "AMM `getReserves`/`slot0`, `balanceOf(pair)`, Chainlink without heartbeat, TWAP with a short window, LP-token pricing.",
        "signals": ["price from a single DEX pool", "spot `balanceOf` ratio", "no `updatedAt`/`answeredInRound` check", "TWAP period shorter than the manipulation cost", "same-block price read after a swap"],
        "proof": "Fork test: flash-borrow, swap to move the pool, call the target, unwind, assert profit; or show a stale feed accepted after the heartbeat.",
        "false_positives": "TWAP long enough / Chainlink with a heartbeat and circuit breaker; price only used for display.",
        "remediation": "Chainlink + heartbeat + sequencer check, or a long TWAP; cap deviations; do not price LP tokens from spot reserves.",
    },
    "flashloan": {
        "title": "Flash-loan-enabled logic",
        "objective": "Show that atomic, uncollateralised capital turns a small logic/price gap into a profit.",
        "surfaces": "borrow/collateral accounting, share pricing, reward snapshots, fee-on-transfer assumptions, callback entrypoints.",
        "signals": ["balance/share ratio read in the same tx", "reward or fee snapshot without a time weight", "callback that trusts the caller", "no minimum holding period"],
        "proof": "Foundry fork with a flash-loan provider (Aave/Balancer/Dodo); one tx, assert profit after repayment.",
        "false_positives": "the path is time-locked or requires a prior epoch; the flash loan fee exceeds the gap.",
        "remediation": "TWAP/oracle, time-weighted balances, commit-reveal or epoch snapshots, callback auth.",
    },
    "donation-inflation": {
        "title": "Donation / share-price inflation",
        "objective": "Prove that a donation (or a first deposit) changes the share price so the next user mints too few shares, or a redeemer extracts too much.",
        "surfaces": "ERC4626/4626-like vaults, lending markets with empty markets, reward pools.",
        "signals": ["`totalSupply()==0` special case with 1:1 shares", "`totalAssets` from `balanceOf(this)`", "no virtual shares / dead shares / decimals offset", "`convertToShares` rounding down"],
        "proof": "Fork: first deposit 1 wei, donate, second depositor mints 0 (or redeems at an inflated price); assert the victim loss.",
        "false_positives": "OpenZeppelin virtual shares/offset, seeded dead shares, internal `totalAssets` tracking (Morpho/Euler style).",
        "remediation": "Virtual shares/offset, dead shares, internal accounting, deposit caps.",
    },
    "rounding-precision": {
        "title": "Rounding, decimals and unit mismatches",
        "objective": "Find a directional rounding or decimal error that compounds into a withdrawable surplus.",
        "surfaces": "share/asset conversions, fee math, interest index, liquidation bonus, price decimals (8 vs 18 vs token decimals).",
        "signals": ["`/` before `*`", "`mulDiv` without an explicit rounding direction", "mixing 1e8/1e18/token decimals", "`unchecked` around balance math", "fee ceil/floor inconsistent with the protocol's favour"],
        "proof": "Fork: repeat the operation N times or use a tiny/huge amount; assert the attacker's balance grows while the protocol's does not.",
        "false_positives": "rounding always in the protocol's favour; bounds make the drift negligible.",
        "remediation": "Explicit rounding direction, high-precision `mulDiv`, unit tests across decimals, fuzz the boundary.",
    },
    "signature-replay": {
        "title": "Signature, permit and replay",
        "objective": "Reuse a signature or bypass the signer/nonce/deadline check.",
        "surfaces": "EIP-2612 permit, EIP-712 intents, meta-transactions, `ecrecover`, multicall, cross-chain messages.",
        "signals": ["`ecrecover` without the `\\x19Ethereum Signed Message` prefix or low-s check", "nonce not consumed / not in the digest", "`chainId`/verifying contract missing from the domain", "permit with no deadline or a shared nonce", "signature accepted after a nonce reset", "off-chain API accepts a client-supplied digest (e.g. `txDataHash`) separate from the signed payload and stores attacker-chosen data; recompute the EIP-712 hash and bind signer/nonce/chain/contract", "same signed request body accepted twice or pending signatures readable without auth"],
        "proof": "Fork: replay the same signature twice, or replay across a fork/chain, or use a malleated signature; assert a second state change.",
        "false_positives": "OZ EIP712 + nonces + deadline; the nonce is consumed before the external call.",
        "remediation": "EIP-712 domain with chainId + verifying contract, per-signer nonce, deadline, low-s, and consume before effects.",
    },
    "arbitrary-call": {
        "title": "Arbitrary call / calldata crafting",
        "objective": "Make the contract call an attacker-chosen target/selector with attacker-chosen data.",
        "surfaces": "multicall, routers, zaps, permit+call, `address.call(data)`, `delegatecall`, bridge message execution.",
        "signals": ["user-supplied `target`/`data` in `.call`/`.delegatecall`", "unchecked interaction length", "multicall that forwards `msg.value` per call", "permit followed by an arbitrary call"],
        "proof": "Fork: pass a malicious target/selector, show the target state change (e.g. approve/transfer) and the fund movement.",
        "false_positives": "target allowlisted, selector allowlisted, `msg.sender` is the target, or the call is a staticcall.",
        "remediation": "Allowlist targets/selectors, verify `msg.sender`, never forward raw calldata from users.",
    },
    "delegatecall": {
        "title": "Delegatecall / proxy storage",
        "objective": "Execute code in the caller's storage context or corrupt proxy storage.",
        "surfaces": "proxies, modules, governance execution, libraries, `delegatecall` to a user/route address.",
        "signals": ["`delegatecall` to a user-supplied address", "implementation slot writable by a non-admin", "storage layout mismatch on upgrade", "uninitialized implementation", "`selfdestruct` in a library"],
        "proof": "Fork: point the delegatecall at a malicious implementation, or write the implementation slot, then show the ownership/fund effect.",
        "false_positives": "target is immutable/allowlisted; the proxy admin is a timelock and the slot is not user-writable.",
        "remediation": "Immutable/allowlisted targets, EIP-1967 slots, storage gaps/namespaced storage, disable implementation init.",
    },
    "business-logic": {
        "title": "Business-logic and accounting",
        "objective": "Break an invariant the protocol assumes (fee, reward, migration, dividend, cap, health) without a generic memory-safety bug.",
        "surfaces": "fee calculation, reward accrual, migration, dividend snapshots, caps, liquidation health, share accounting.",
        "signals": ["fee formula missing a unit/scale", "reward snapshot at the wrong time", "migration copies balances without settling", "cap checked before/after the wrong variable", "health checked before the state change"],
        "proof": "Model the invariant in Foundry; run the sequence; assert the invariant breaks and the attacker profits or a user is locked out.",
        "false_positives": "the invariant is intentionally loose; an admin/keeper is expected to correct it.",
        "remediation": "State the invariant, check it after the state change, add a fuzz/invariant test.",
    },
    "unchecked-input": {
        "title": "Unchecked input / validation gap",
        "objective": "Feed a value the code assumes is bounded, canonical or non-zero.",
        "surfaces": "amounts, addresses, arrays, lengths, signatures, routes, token decimals.",
        "signals": ["no zero-address/zero-amount check", "array lengths not matched", "`abi.decode` of untrusted data without a length check", "token decimals assumed 18", "calldata length not verified"],
        "proof": "Fork: pass the malformed input; show the state corruption or fund loss.",
        "false_positives": "the caller is trusted and the value is validated upstream.",
        "remediation": "Validate zero/length/range/decimals; use typed structs and checked decode.",
    },
    "mev-sandwich": {
        "title": "MEV / sandwich / front-running",
        "objective": "Show a predictable value transfer that a searcher can capture by ordering around a victim.",
        "surfaces": "swaps without slippage, oracle updates, liquidations, auctions, reward claims.",
        "signals": ["`minAmountOut == 0`", "oracle update in a separate tx from the trade", "auction price reset by the first buyer", "liquidation bonus visible in the mempool"],
        "proof": "Fork: simulate the victim and the sandwich in the same block; assert the searcher profit and victim loss.",
        "false_positives": "private mempool/protected RPC; slippage bound tight; the value is below gas.",
        "remediation": "Slippage bounds, commit-reveal, batch auctions, private order flow.",
    },
    "governance": {
        "title": "Governance and timelock",
        "objective": "Pass or execute a proposal that transfers value or changes a critical parameter outside the intended process.",
        "surfaces": "governor, timelock, multisig, voting escrow, delegatecall execution.",
        "signals": ["proposal executes arbitrary calldata", "quorum snapshot manipulable", "timelock bypass", "flash-loaned voting power"],
        "proof": "Fork: build the proposal, vote, execute; assert the treasury/parameter change.",
        "false_positives": "the timelock/multisig is trusted and the proposal is authorised.",
        "remediation": "Timelock, quorum snapshot, execution allowlist, veto.",
    },
    "initialization": {
        "title": "Initialization / first-caller",
        "objective": "Become the owner/initializer of a proxy or implementation before the legitimate deployer.",
        "surfaces": "UUPS/Transparent proxies, `initialize`, `init`, `setUp`, implementation contracts.",
        "signals": ["`initialize` without `initializer`/`onlyOwner`", "implementation not `_disableInitializers()`", "initialize callable on the implementation", "no atomic deploy+init"],
        "proof": "Fork: call `initialize` from an attacker EOA; show ownership/parameter change.",
        "false_positives": "the proxy is already initialized; the implementation constructor disables initializers.",
        "remediation": "`initializer` + `_disableInitializers()` in the constructor; atomic deploy/init; timelock.",
    },
    "bridge": {
        "title": "Bridge / cross-chain message",
        "objective": "Forge or replay a cross-chain message, or bypass the source-chain/peer check.",
        "surfaces": "LayerZero/Wormhole/Axelar adapters, message receivers, `lzReceive`, `execute`, nonce/peer checks.",
        "signals": ["missing `peer`/`srcChainId` check", "message replay (no nonce)", "arbitrary `_to`/payload execution", "unchecked gas/refund"],
        "proof": "Fork/mock endpoint: deliver a crafted message; assert mint/unlock/execute.",
        "false_positives": "the endpoint is trusted and the peer is pinned; the message id is consumed.",
        "remediation": "Pin peer/chain, consume message ids, verify payload, rate-limit.",
    },
    "token-mechanics": {
        "title": "Fee-on-transfer / rebasing / approval",
        "objective": "Exploit a token that does not transfer exactly the requested amount, or an allowance that is not what it seems.",
        "surfaces": "deposit/withdraw accounting, `transferFrom` amount, rebasing balances, infinite approvals.",
        "signals": ["accounting uses `amount` instead of the balance delta", "`approve` from user input", "`transferFrom` return ignored", "rebasing token in a share vault"],
        "proof": "Fork with a fee-on-transfer/rebasing mock; assert the vault books more than it received or the user withdraws more than deposited.",
        "false_positives": "the token is standard and allowlisted; the code measures the delta.",
        "remediation": "Measure balance deltas, use `safeTransfer` + return check, avoid rebasing in share accounting.",
    },
    "liquidation-bad-debt": {
        "title": "Liquidation / bad debt",
        "objective": "Prevent a liquidation, over-liquidate, or leave the protocol with unbacked debt.",
        "surfaces": "health factor, liquidation threshold, bonus, grace/expiry, oracle, collateral cap.",
        "signals": ["health checked before the state change", "bonus not included in the max repay", "stale price at liquidation", "partial liquidation that restores health incorrectly", "no bad-debt socialization"],
        "proof": "Fork: drop the collateral price, liquidate, assert the protocol's shortfall or the agent's over-loss.",
        "false_positives": "the liquidation is admin/keeper-gated and the oracle is robust.",
        "remediation": "Post-state health check, include the bonus, TWAP oracle, bad-debt socialisation.",
    },
    "slippage": {
        "title": "Slippage / min-out",
        "objective": "Execute at a price the user did not consent to.",
        "surfaces": "swap, mint, redeem, deposit, withdraw, zap.",
        "signals": ["`minAmountOut == 0`", "min-out computed from a manipulable quote", "deadline missing", "fee applied after the min-out check"],
        "proof": "Fork: move the price before the victim tx; assert the victim receives less than the bound.",
        "false_positives": "the bound is set off-chain and enforced on-chain; private order flow.",
        "remediation": "Enforce a user-supplied min-out and deadline on-chain.",
    },
    "dos": {
        "title": "Denial of service / lock",
        "objective": "Make a fund-moving or time-sensitive path revert for everyone, or lock a user's funds.",
        "surfaces": "loops over unbounded arrays, push-to-array, external call to a reverting receiver, rounding to zero, paused state.",
        "signals": ["unbounded loop over user-controlled array", "`transfer` to a contract that reverts", "division by zero / underflow on a boundary", "a single bad actor blocks a shared queue"],
        "proof": "Fork: add the blocking element; assert the fund-moving call reverts for a normal user.",
        "false_positives": "the array is bounded by an admin cap; pull-payment pattern; the revert is intentional.",
        "remediation": "Pull payments, bounded arrays, try/catch, per-user isolation.",
    },
    "upgrade-proxy": {
        "title": "Upgradeable proxy",
        "objective": "Upgrade to a malicious implementation or corrupt the proxy/implementation storage.",
        "surfaces": "UUPS `_authorizeUpgrade`, Transparent admin, beacon, initializer, storage layout.",
        "signals": ["`_authorizeUpgrade` missing/weak", "implementation slot writable", "storage layout changed on upgrade", "initializer callable on the implementation"],
        "proof": "Fork: upgrade to a malicious implementation as the attacker; assert ownership/fund effect.",
        "false_positives": "the admin is a timelock; the implementation is immutable.",
        "remediation": "Strong `_authorizeUpgrade`, EIP-1967, storage gaps, disable implementation init.",
    },
    "private-key": {
        "title": "Compromised key / operational",
        "objective": "Attribute an incident to key compromise rather than a code bug; keep it out of the code-finding queue.",
        "surfaces": "deployer/owner keys, hot wallets, signer infrastructure.",
        "signals": ["owner key moved funds directly", "no contract call in the attack tx", "key leaked in source/logs"],
        "proof": "On-chain: the attacker EOA signs a transfer; no vulnerable contract path.",
        "false_positives": "a privileged function was abused by a compromised role, not a key.",
        "remediation": "Multisig/timelock, key rotation, HSMs, least privilege.",
    },
}

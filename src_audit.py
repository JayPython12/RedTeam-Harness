#!/usr/bin/env python3
"""src_audit.py - source-assisted review for common high-impact sinks.

This is not a compiler or a taint tracker. It is a fast, deterministic pass
over a local codebase (plugin, theme, service) that flags the patterns most
likely to become exploitable, with file/line evidence for manual review.

Use it when you have source (WordPress plugin, open-source app, your own
service). It complements the dynamic harness: dynamic proves reachability,
source review explains why a sink is dangerous.

Usage:
  python3 src_audit.py ./wp-content/plugins/acme -o src_findings.json
  python3 src_audit.py ./src --include .php,.js,.py --json
"""
import argparse
import hashlib
import json
import os
import re
import sys


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


def _rule(rid, title, sev, cwe, exts, pattern, note="", requires=None,
          absent=None, unless=None):
    """One line-oriented rule with optional file/line guards.

    requires  regexes that must all appear somewhere in the file
    absent    regexes that must NOT appear anywhere in the file
    unless    skip an individual line that matches this regex
    """
    return {"id": rid, "title": title, "severity": sev, "cwe": cwe,
            "exts": exts, "pattern": re.compile(pattern, re.I), "note": note,
            "requires": [re.compile(r, re.I) for r in _as_list(requires)],
            "absent": [re.compile(r, re.I) for r in _as_list(absent)],
            "unless": re.compile(unless, re.I) if unless else None}


RULES = [
    # PHP / WordPress
    _rule("php-cmd", "PHP command execution with request input", "CRITICAL",
          "CWE-78", (".php",),
          r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-eval", "PHP eval() with request input", "CRITICAL", "CWE-95",
          (".php",), r"\beval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-unserialize", "PHP unserialize() with request input", "CRITICAL",
          "CWE-502", (".php",),
          r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-lfi", "PHP include/require with request input", "HIGH",
          "CWE-98", (".php",),
          r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-upload", "PHP upload keeps the client filename", "HIGH",
          "CWE-434", (".php",),
          r"move_uploaded_file\s*\([^,]+,\s*[^)]*\$_(?:FILES)[^\]]*\]\s*\[\s*['\"]name['\"]"),
    _rule("wp-sqli", "WordPress SQL query concatenates request input", "HIGH",
          "CWE-89", (".php",),
          r"\$wpdb->(?:query|get_results|get_var|get_row)\s*\(\s*['\"].*?['\"]\s*\.\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-file-read", "PHP file read with request input", "HIGH",
          "CWE-22", (".php",),
          r"\b(?:file_get_contents|readfile|fopen|file)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),

    # JavaScript / TypeScript
    _rule("js-eval", "JavaScript eval() with browser-controlled input", "HIGH",
          "CWE-95", (".js", ".ts", ".jsx", ".tsx"),
          r"\beval\s*\(\s*(?:location|document|window|req|params|search)"),
    _rule("js-html", "Unsanitised HTML sink (dangerouslySetInnerHTML)", "MEDIUM",
          "CWE-79", (".js", ".ts", ".jsx", ".tsx"),
          r"dangerouslySetInnerHTML\s*=\s*\{\s*\{?\s*__html"),
    _rule("js-innerhtml", "innerHTML assigned from a variable", "MEDIUM",
          "CWE-79", (".js", ".ts", ".jsx", ".tsx"),
          r"\.innerHTML\s*=\s*(?!['\"])"),

    # Python
    _rule("py-pickle", "pickle.loads() on untrusted data", "HIGH", "CWE-502",
          (".py",), r"\bpickle\.loads?\s*\("),
    _rule("py-yaml", "yaml.load() without a safe loader", "MEDIUM", "CWE-502",
          (".py",), r"\byaml\.load\s*\((?!.*Loader)"),
    _rule("py-shell", "subprocess with shell=True", "MEDIUM", "CWE-78",
          (".py",), r"subprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True"),
    _rule("py-eval", "Python eval/exec on request data", "HIGH", "CWE-95",
          (".py",), r"\b(?:eval|exec)\s*\(\s*(?:request|input|params)"),

    # Secrets (language-agnostic)
    _rule("secret-aws", "AWS access key ID in source", "HIGH", "CWE-798",
          (".php", ".js", ".ts", ".py", ".env", ".json", ".yml", ".yaml", ".txt", ""),
          r"\bAKIA[0-9A-Z]{16}\b"),
    _rule("secret-private-key", "Private key material in source", "CRITICAL",
          "CWE-798", ("", ".pem", ".key", ".txt"),
          r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    _rule("secret-github", "GitHub token in source", "HIGH", "CWE-798",
          ("", ".env", ".json", ".yml", ".yaml", ".txt"),
          r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    _rule("secret-slack", "Slack token in source", "HIGH", "CWE-798",
          ("", ".env", ".json", ".yml", ".yaml", ".txt"),
          r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),

    # ── Solidity / EVM DeFi ────────────────────────────────────────────────
    # Positive, review-oriented indicators. `requires`/`absent` keep the
    # noisiest ones scoped to files that actually look like the relevant code.
    _rule("sol-minout-zero", "Slippage bound set to zero", "HIGH", "CWE-20",
          (".sol",),
          r"\b(?:minOut|minAmountOut|amountOutMin|minReturn|minimumOut|minReceived)\b\s*[=:]\s*0\b",
          "A zero minimum accepts any execution price; set a real bound."),
    _rule("sol-initialize-unguarded",
          "One-time initializer may be front-run or re-called", "HIGH",
          "CWE-665", (".sol",), r"\bfunction\s+initialize\w*\s*\(",
          "Add an initializer/onlyOwner guard and an initialized flag.",
          requires=(r"\bcontract\s+\w+",),
          absent=r"\b(?:initializer|reinitializer|onlyOwner|initialized)\b",
          unless=r";\s*$"),
    _rule("sol-donation-equality",
          "Strict balance equality is breakable by donation", "MEDIUM",
          "CWE-697", (".sol",),
          r"(?:address\s*\(\s*this\s*\)\s*\.balance|"
          r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\))\s*(?:==|!=)|"
          r"(?:==|!=)\s*(?:address\s*\(\s*this\s*\)\s*\.balance|"
          r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\))",
          "Track balances in state instead of comparing live token/ETH balance."),
    _rule("sol-oracle-staleness",
          "Price feed read without an explicit staleness check", "MEDIUM",
          "CWE-672", (".sol",), r"\blatestRoundData\s*\(",
          "Require updatedAt freshness and answeredInRound >= roundId.",
          absent=r"\b(?:updatedAt|answeredInRound)\b"),
    _rule("sol-unsafe-downcast", "Unsafe integer downcast", "MEDIUM",
          "CWE-197", (".sol",),
          r"\buint(?:8|16|32|64|128)\s*\(",
          "Use SafeCast or bound the value before narrowing.",
          unless=r"block\.(?:timestamp|number|chainid)\b|\brequire\s*\("),
    _rule("sol-token2022-fee",
          "Token-2022 transfer fee may be missing from accounting", "MEDIUM",
          "CWE-840", (".sol",), r"\b(?:Token2022|token_2022|transferFee|transfer_fee)\b",
          "Deduct the extension fee from the received amount before booking."),
    _rule("sol-requested-not-received",
          "Accounting books the requested, not received, amount", "MEDIUM",
          "CWE-840", (".sol",), r"\btransferFrom\s*\([^;]*\bamount\b",
          "Measure the balance delta for fee-on-transfer/rebasing tokens.",
          requires=(r"\btransferFrom\b", r"\+=\s*(?:amount|_amount|value)\b"),
          absent=r"\b(?:balanceBefore|beforeBalance|balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\))",
          unless=r"^\s*function\s+"),
    _rule("sol-first-depositor",
          "Share accounting may allow first-depositor inflation", "MEDIUM",
          "CWE-682", (".sol",),
          r"\b(?:convertToShares|previewDeposit|previewMint)\s*\(",
          "Seed dead shares or use virtual shares/offset; test donation attacks.",
          requires=(r"\b(?:totalAssets|totalSupply)\b", r"\bcontract\s+\w+"),
          absent=r"\b(?:virtual|decimalsOffset|MINIMUM_LIQUIDITY|deadShares)\b"),
    _rule("sol-first-deposit-mint",
          "First deposit mints 1:1 with no dead shares/virtual offset", "HIGH",
          "CWE-682", (".sol",),
          r"\btotalSupply\s*\(\s*\)\s*==\s*0\b",
          "A 1-wei first deposit plus a donation can make the next depositor mint 0 shares; seed dead shares or use virtual shares/offset.",
          requires=(r"\bfunction\s+_?deposit\b",),
          absent=r"\b(?:virtual|decimalsOffset|MINIMUM_LIQUIDITY|deadShares|_decimalsOffset)\b"),
    _rule("sol-reward-zero-supply",
          "Reward rate can be set while share supply is zero", "MEDIUM",
          "CWE-682", (".sol",), r"\b(?:rewardRate|notifyRewardAmount|_setRewardRate)\b",
          "Guard accrual when totalSupply()==0 to avoid locked/mis-distributed rewards.",
          requires=(r"\btotalSupply\b",),
          absent=r"\btotalSupply\s*\(\s*\)\s*==\s*0\b"),
    _rule("sol-pause-skip", "Fund-moving path may skip the pause check", "LOW",
          "CWE-693", (".sol",),
          r"\bfunction\s+(?:swap|exchange|deposit|withdraw|liquidate)\w*\s*\(",
          "Confirm every fund-moving entrypoint carries whenNotPaused.",
          requires=(r"\bwhenNotPaused\b",), unless=r"\bwhenNotPaused\b"),
    _rule("sol-user-favoured-rounding",
          "Conversion may round in the user's favour", "LOW", "CWE-682",
          (".sol",), r"\b(?:convertToShares|convertToAssets)\s*\(",
          "Check rounding direction; round against the user and in the protocol's favour.",
          absent=r"\b(?:Rounding\.(?:Up|Down)|mulDiv\s*\([^)]*,\s*(?:true|false)\b)"),

    # ── Derived from the 2025-2026 incident corpus (defi_training.py) ───────
    _rule("sol-tx-origin-auth", "Authorization uses tx.origin", "HIGH",
          "CWE-287", (".sol",),
          r"\b(?:require|if)\s*\([^;]*\btx\.origin\b",
          "A contract intermediary can be phished; use msg.sender + roles.",
          requires=(r"\b(?:onlyOwner|require|if)\b",), unless=r"^\s*//"),
    _rule("sol-delegatecall-data",
          "delegatecall with caller-supplied calldata", "HIGH", "CWE-829",
          (".sol",),
          r"\.delegatecall\s*\(\s*(?:_?data|calldata|payload|_payload|abi\.encode)",
          "Target/selector must be immutable or allowlisted; never forward user calldata.",
          requires=(r"\.delegatecall\s*\(",),
          absent=(r"\bimmutable\b", r"allowlist|whitelist"), unless=r"^\s*//"),
    _rule("sol-arbitrary-call-data",
          "Raw call with caller-supplied calldata", "HIGH", "CWE-829",
          (".sol",),
          r"\.call\s*(?:\{[^;]*\}\s*)?\(\s*(?:_?data|calldata|payload|_payload)\b",
          "Allowlist target+selector or verify msg.sender before forwarding.",
          requires=(r"\.call\s*\(",), absent=(r"allowlist|whitelist",),
          unless=r"^\s*//"),
    _rule("sol-spot-reserve-price",
          "Price from AMM spot reserves / slot0", "HIGH", "CWE-682",
          (".sol",),
          r"\b(?:getReserves\s*\(|slot0\s*\(|balanceOf\s*\(\s*(?:pair|pool)\b)",
          "Flash-manipulable; use a long TWAP or Chainlink + heartbeat.",
          requires=(r"\b(?:price|oracle|quote|reserve)\b",),
          absent=(r"twap|observe\s*\(|consult\s*\(",), unless=r"^\s*//"),
    _rule("sol-ecrecover-manual",
          "Manual ecrecover without domain separation", "HIGH", "CWE-347",
          (".sol",), r"\becrecover\s*\(",
          "Use EIP-712 + nonce + deadline; check low-s; bind chainId/contract.",
          requires=(r"\becrecover\s*\(",),
          absent=(r"EIP712|DOMAIN_SEPARATOR|toTypedDataHash|SignatureChecker",),
          unless=r"^\s*//"),
    _rule("sol-permit-no-nonce",
          "Permit/signature path without a consumed nonce", "MEDIUM",
          "CWE-347", (".sol",), r"\bpermit\s*\(",
          "Consume a per-signer nonce and enforce a deadline.",
          requires=(r"\bpermit\s*\(",),
          absent=(r"nonces?\s*\(|_useNonce|deadline",), unless=r"^\s*//"),
    _rule("sol-flashloan-callback-unauth",
          "Flash-loan callback does not verify the initiator", "HIGH",
          "CWE-287", (".sol",),
          r"\b(?:onFlashLoan|executeOperation|receiveFlashLoan|uniswapV3FlashCallback)\s*\(",
          "Require initiator/msg.sender == the expected pool before acting.",
          requires=(r"\b(?:onFlashLoan|executeOperation|receiveFlashLoan|uniswapV3FlashCallback)\b",),
          absent=(r"initiator\s*==|msg\.sender\s*==|onlyPool|require\s*\(\s*_?initiator",),
          unless=r"^\s*//"),
    _rule("sol-rounding-before-mul",
          "Division before multiplication (precision loss)", "MEDIUM",
          "CWE-682", (".sol",), r"\b\w+\s*/\s*\w+\s*\*",
          "Reorder or use mulDiv with an explicit rounding direction.",
          requires=(r"\b(?:shares|assets|amount|price|fee)\b",),
          absent=(r"mulDiv|Rounding\.",), unless=r"^\s*//"),
    _rule("sol-unchecked-balance-math",
          "Unchecked arithmetic around balances", "MEDIUM", "CWE-190",
          (".sol",), r"\bunchecked\s*\{",
          "Only safe when an invariant bounds the operands; document it.",
          requires=(r"\b(?:balance|amount|shares|debt)\b",), unless=r"^\s*//"),
    _rule("sol-erc20-return-ignored",
          "ERC-20 transfer return value ignored", "LOW", "CWE-252",
          (".sol",), r"\bIERC20\([^)]*\)\.transfer(?:From)?\s*\(",
          "Use SafeERC20 or check the boolean; non-standard tokens return false.",
          requires=(r"\bIERC20\(",), absent=(r"SafeERC20|safeTransfer",),
          unless=r"^\s*//"),
    _rule("sol-timestamp-randomness",
          "Block attributes used as randomness", "MEDIUM", "CWE-330",
          (".sol",),
          r"\b(?:block\.timestamp|blockhash|prevrandao)\b[^;]*(?:%|keccak256)",
          "Validator-influenceable; use a commit-reveal or VRF.",
          requires=(r"\b(?:block\.timestamp|blockhash|prevrandao)\b",),
          absent=(r"VRF|commitReveal|commit_reveal",), unless=r"^\s*//"),
    _rule("sol-selldestruct", "selfdestruct present", "HIGH", "CWE-284",
          (".sol",), r"\bselfdestruct\s*\(",
          "Removes code and can force-send ETH; confirm access control and intent.",
          requires=(r"\bselfdestruct\s*\(",), unless=r"^\s*//"),
    _rule("sol-health-before-transfer",
          "Health check may not run after the state change", "LOW",
          "CWE-696", (".sol",),
          r"\bfunction\s+(?:liquidate|withdraw|borrow)\w*\s*\(",
          "Re-check health after the state change; a 1-wei action can create bad debt.",
          requires=(r"\b(?:health|ltv|liquidationThreshold)\b",),
          absent=(r"_checkHealth|healthAfter|validateHealth",), unless=r"^\s*//"),
    _rule("sol-oracle-decimal-mix",
          "Price feed decimals mixed with token decimals", "LOW", "CWE-681",
          (".sol",), r"\b(?:1e8|10\s*\*\*\s*8|1e18|10\s*\*\*\s*18)\b",
          "Normalise the feed decimals and the token decimals explicitly.",
          requires=(r"\b(?:price|oracle|getPrice)\b",),
          absent=(r"decimals\(\)|1e8\s*\*\*|10\s*\*\*\s*decimals",),
          unless=r"^\s*//"),

    # ── Solana / Anchor (Rust) ──────────────────────────────────────────────
    _rule("rs-unchecked-account",
          "Unchecked/zeroed account crosses the trust boundary", "HIGH",
          "CWE-345", (".rs",), r"\b(?:UncheckedAccount|AccountInfo)\s*<\s*'info\s*>",
          "Assert owner/address/seeds; a zeroed system account can pass a loose type check."),
    _rule("rs-init-if-needed", "Re-initialisable account can be front-run", "MEDIUM",
          "CWE-665", (".rs",), r"\binit_if_needed\b",
          "Guard one-time init with is_initialized and an authority signer."),
    _rule("rs-u64-cast", "Silent integer truncation via `as`", "HIGH",
          "CWE-197", (".rs",), r"\bas\s+u(?:8|16|32|64|128)\b",
          "Use checked conversions (try_into) and reject out-of-range inputs."),
    _rule("rs-crank-auth", "Permissionless crank may move funds", "MEDIUM",
          "CWE-862", (".rs",),
          r"\bpub\s+fn\s+(?:crank|harvest|rebalance|claim|settle|liquidate)\w*\s*\(",
          "Verify the caller is the expected authority/keeper and effects are bounded."),
    _rule("rs-close-account", "Closing a token account can block settlement", "MEDIUM",
          "CWE-664", (".rs",), r"\b(?:close_account|CloseAccount)\b",
          "Recreate/verify the ATA before settlement, or pin the destination."),
    _rule("rs-transfer-checked", "Token-2022 fee may be missing from accounting",
          "MEDIUM", "CWE-840", (".rs",), r"\btransfer_checked\s*\(",
          "Read pre/post balances or TransferFee config; amount != received."),
    _rule("rs-pda-from-arg", "PDA seeds may come from an unverified argument",
          "MEDIUM", "CWE-345", (".rs",),
          r"\bseeds\s*=\s*\[[^\]]*\b(?:user|authority|owner|admin)\b(?!\s*\.key\s*\()",
          "Derive the PDA from signer.key()/ctx.accounts with the canonical bump."),
    _rule("rs-has-one-pool", "Position/pool relationship may not be constrained",
          "LOW", "CWE-345", (".rs",),
          r"\bpub\s+(?:position|stake|deposit|receipt)\w*\s*:\s*"
          r"(?:Account|Box|AccountLoader)\s*<\s*'info",
          "Bind the child account to its parent with has_one = pool or an explicit check.",
          requires=(r"#\s*\[\s*derive\s*\(\s*Accounts\s*\)\s*\]",),
          absent=r"\bhas_one\s*=\s*|\bconstraint\s*="),

    # ── Web/API source audit additions (codeaudit adaptation) ─────────────
    _rule("js-ssrf", "HTTP client target built from request-controlled input",
          "MEDIUM", "CWE-918", (".js", ".ts", ".jsx", ".tsx"),
          r"\b(?:fetch|axios(?:\.\w+)?|request|got)\s*\(\s*"
          r"(?:req\.|request\.|ctx\.request|params|query|location\.)",
          "Allowlist outbound destinations and block metadata/loopback ranges."),
    _rule("js-open-redirect",
          "Redirect target built from request-controlled input", "MEDIUM",
          "CWE-601", (".js", ".ts", ".jsx", ".tsx"),
          r"\b(?:res|response|ctx)\.redirect\s*\(\s*"
          r"(?:req\.|request\.|params|query|body)",
          "Use an allowlist or local path mapping, not an arbitrary URL."),
    _rule("js-jwt-decode", "JWT decoded without an obvious verification call",
          "MEDIUM", "CWE-347", (".js", ".ts", ".jsx", ".tsx"),
          r"\bjwt\.decode\s*\(",
          "Use jwt.verify with a fixed algorithm allowlist; decode() is not auth.",
          requires=(r"\bjwt\.decode\s*\(",)),
    _rule("js-trust-proxy",
          "Express trust proxy enabled; verify forwarded-header trust", "LOW",
          "CWE-290", (".js", ".ts", ".jsx", ".tsx"),
          r"\.set\s*\(\s*['\"]trust proxy['\"]\s*,\s*true\s*\)",
          "Only trust proxies you control; do not use X-Forwarded-* for auth."),
    _rule("py-ssrf", "Python HTTP client target built from request input",
          "MEDIUM", "CWE-918", (".py",),
          r"\b(?:requests|httpx|session)\.(?:get|post|put|delete|request)\s*\("
          r"[^\n]*(?:request\.|params|args|data|input\()",
          "Allowlist outbound destinations and block metadata/loopback ranges."),
    _rule("py-open-redirect", "Redirect target built from request input",
          "MEDIUM", "CWE-601", (".py",),
          r"\bredirect\s*\(\s*(?:request\.|flask\.request|args|params)",
          "Use an allowlist or local path mapping, not an arbitrary URL."),
    _rule("py-jwt-no-verify", "JWT decoded with signature verification disabled",
          "HIGH", "CWE-347", (".py",),
          r"jwt\.decode\s*\(",
          "Always verify the signature with a fixed algorithm allowlist.",
          requires=(r"jwt\.decode\s*\(", r"verify\s*=\s*False")),
    _rule("py-ssti", "Server-side template built from a string",
          "HIGH", "CWE-1336", (".py",),
          r"render_template_string\s*\(",
          "Render static templates with context variables; do not build templates from input."),
    _rule("py-sql-format",
          "SQL execution uses an f-string or concatenation", "HIGH",
          "CWE-89", (".py",),
          r"\.(?:execute|executemany)\s*\(\s*(?:f[\"']|[^\n]*\+)",
          "Use parameterized queries; never format SQL with request/input values.",
          requires=(r"\.(?:execute|executemany)\s*\(",)),
    _rule("py-debug-true", "Python web app runs with debug enabled", "MEDIUM",
          "CWE-489", (".py",),
          r"\b(?:debug\s*=\s*True|DEBUG\s*=\s*True)\b",
          "Disable debug mode in production; it can expose tracebacks/console."),
    _rule("config-cors-wildcard-credentials",
          "CORS allows any origin together with credentials", "HIGH",
          "CWE-942", (".conf", ".nginx", ".yaml", ".yml", ".json", ".py", ".js", ".ts"),
          r"Access-Control-Allow-Origin(?:\s*[:=]\s*|\s+)['\"]?\*",
          "Reflect only an explicit allowlist when credentials are enabled.",
          requires=(r"Access-Control-Allow-Credentials(?:\s*[:=]\s*|\s+)['\"]?true",
                    r"Access-Control-Allow-Origin(?:\s*[:=]\s*|\s+)['\"]?\*")),
    _rule("config-forwarded-host-trust",
          "Proxy forwards a client-controlled Host/Host-derived header", "LOW",
          "CWE-290", (".conf", ".nginx"),
          r"proxy_set_header\s+X-Forwarded-Host\s+\$http_host\s*;",
          "Forward an explicit trusted host value; verify app does not use it for auth/redirects."),
]

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv",
             "__pycache__", "target", ".idea", ".next"}
NONPROD_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures",
                "mocks", "docs", "documentation", "testdata"}
NONPROD_FILE_RE = re.compile(
    r"(?:^test_.*|.*_test\.[^.]+|.*\.(?:test|spec)\.[^.]+|^conftest\.py$|"
    r"^setup\.py$|^(?:webpack|vite|rollup)\.config\.[^.]+$|"
    r".*\.min\.js$|.*_pb2\.py$)", re.I)
MAX_FILE = 1_500_000


def _fp(path, line, rule_id):
    return hashlib.sha256(f"{path}:{line}:{rule_id}".encode()).hexdigest()[:16]


def _iter_files(root, include_nonproduction=False, include=None):
    exts = None
    if include:
        exts = {e if e.startswith(".") else "." + e for e in include}
    for dirpath, dirnames, filenames in os.walk(root):
        skip = set(SKIP_DIRS)
        if not include_nonproduction:
            skip |= NONPROD_DIRS
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        for name in sorted(filenames):
            if not include_nonproduction and NONPROD_FILE_RE.match(name):
                continue
            path = os.path.join(dirpath, name)
            ext = os.path.splitext(name)[1].lower()
            if exts is not None and ext not in exts:
                continue
            try:
                if os.path.getsize(path) > MAX_FILE:
                    continue
                text = open(path, "r", encoding="utf-8", errors="ignore").read()
            except Exception:  # noqa: BLE001
                continue
            if "\x00" in text[:1000]:
                continue
            yield path, ext, text


def scan(root, include=None, max_findings=1000, include_nonproduction=False):
    findings = []
    for path, ext, text in _iter_files(
            root, include_nonproduction=include_nonproduction, include=include):
        rel = os.path.relpath(path, root)
        for rule in RULES:
            if rule["exts"] and "" not in rule["exts"] and ext not in rule["exts"]:
                continue
            if any(not rx.search(text) for rx in rule["requires"]):
                continue
            if any(rx.search(text) for rx in rule["absent"]):
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                if rule["unless"] and rule["unless"].search(line):
                    continue
                if rule["pattern"].search(line):
                    findings.append({
                        "module": "src_audit",
                        "severity": rule["severity"],
                        "title": rule["title"],
                        "url": f"{path}:{lineno}",
                        "file": path,
                        "line": lineno,
                        "detail": f"{rule['id']} / {rule['cwe']} {rule['note']}".strip(),
                        "evidence": line.strip()[:400],
                        "confidence": "candidate",
                        "proof_basis": "static-analysis-unexecuted",
                        "requires_manual_review": True,
                        "fingerprint": _fp(rel, lineno, rule["id"]),
                    })
                    if len(findings) >= max_findings:
                        return findings
    return findings


ROUTE_PATTERNS = {
    ".py": [
        re.compile(r"@(?:app|router|api|bp|blueprint)\.(?:route|get|post|put|"
                   r"patch|delete)\(\s*['\"]([^'\"]+)['\"]", re.I),
        re.compile(r"add_url_rule\(\s*['\"]([^'\"]+)['\"]", re.I),
    ],
    ".js": [
        re.compile(r"\b(?:app|router|server)\.(get|post|put|patch|delete|all)"
                   r"\(\s*['\"`]([^'\"`]+)['\"`]", re.I),
    ],
    ".ts": [
        re.compile(r"\b(?:app|router|server)\.(get|post|put|patch|delete|all)"
                   r"\(\s*['\"`]([^'\"`]+)['\"`]", re.I),
    ],
}
INPUT_SOURCE_RE = re.compile(
    r"\b(request\.(?:args|form|json|values|headers|cookies|files|query|body)|"
    r"req\.(?:query|params|body|headers|cookies)|ctx\.request|"
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER))\b")
DEFENSE_PATTERNS = [
    ("auth", re.compile(
        r"\b(?:login_required|jwt_required|requires_auth|authenticate|"
        r"isAuthenticated|requireAuth|authorize|permission_required|"
        r"onlyOwner|onlyAdmin|middleware\.auth)\b")),
    ("sanitize", re.compile(
        r"\b(?:escapeHtml|DOMPurify\.sanitize|html\.escape|bleach\.clean|"
        r"sanitize|validator|zod|yup|joi|parameterized|prepared)\b", re.I)),
    ("csrf", re.compile(r"\b(?:csrf|csurf|CSRFProtect|csrf_token)\b", re.I)),
    ("cors", re.compile(r"\b(?:CORS|cors|Access-Control-Allow-Origin)\b", re.I)),
    ("orm", re.compile(
        r"\b(?:sequelize|prisma|mongoose|typeorm|sqlalchemy|knex|"
        r"django\.db|ActiveRecord|EntityManager)\b", re.I)),
]


def inventory(root, include_nonproduction=False):
    """Best-effort input inventory + shared defense catalog for codeaudit."""
    entrypoints, input_sources, defenses = [], [], []
    files_scanned = 0
    for path, ext, text in _iter_files(
            root, include_nonproduction=include_nonproduction):
        files_scanned += 1
        rel = os.path.relpath(path, root)
        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            if ext in ROUTE_PATTERNS:
                for rx in ROUTE_PATTERNS[ext]:
                    for match in rx.finditer(line):
                        if match.lastindex >= 2:
                            method = match.group(1).upper()
                            route = match.group(2)
                        else:
                            method, route = "ANY", match.group(1)
                            if ext == ".py":
                                mm = re.search(
                                    r"@[\w.]+\.(route|get|post|put|patch|delete)\b",
                                    line, re.I)
                                if mm and mm.group(1).lower() != "route":
                                    method = mm.group(1).upper()
                        entrypoints.append({
                            "type": "http", "method": method,
                            "path": route, "file": rel, "line": lineno,
                        })
            if len(input_sources) < 2000 and INPUT_SOURCE_RE.search(line):
                input_sources.append({
                    "file": rel, "line": lineno,
                    "source": INPUT_SOURCE_RE.search(line).group(0),
                })
            for kind, rx in DEFENSE_PATTERNS:
                if rx.search(line) and len(defenses) < 500:
                    defenses.append({
                        "kind": kind, "file": rel, "line": lineno,
                        "evidence": line.strip()[:180],
                    })
    # De-duplicate entrypoints by file/line/path.
    seen, unique_eps = set(), []
    for item in entrypoints:
        key = (item["file"], item["line"], item["path"], item["method"])
        if key not in seen:
            seen.add(key)
            unique_eps.append(item)
    return {
        "root": str(root),
        "files_scanned": files_scanned,
        "entrypoints": unique_eps,
        "input_sources": input_sources,
        "defense_catalog": defenses,
        "notes": [
            "best-effort static inventory; each entrypoint still needs explicit "
            "disposition (traced, tested safe, or eliminated with evidence)",
        ],
    }


def main():
    ap = argparse.ArgumentParser(description="Source-assisted sink review")
    ap.add_argument("path", help="file or directory to scan")
    ap.add_argument("-o", "--output", help="write findings JSON here")
    ap.add_argument("--inventory", help="write input inventory + defense catalog JSON")
    ap.add_argument("--include", help="comma-separated extensions (e.g. .php,.js)")
    ap.add_argument("--json", action="store_true", help="print JSON to stdout")
    ap.add_argument("--include-nonproduction", action="store_true",
                    help="also scan tests, docs, fixtures and build config")
    ap.add_argument("--max", type=int, default=1000)
    args = ap.parse_args()

    include = args.include.split(",") if args.include else None
    root = args.path
    if os.path.isfile(root):
        findings = scan(os.path.dirname(root) or ".", include=include,
                        max_findings=args.max)
        findings = [f for f in findings
                    if os.path.abspath(f["file"]) == os.path.abspath(root)]
    else:
        findings = scan(root, include=include, max_findings=args.max,
                        include_nonproduction=args.include_nonproduction)

    inv = None
    if args.inventory:
        inv_root = (os.path.dirname(root) or ".")
        if not os.path.isdir(root):
            inv = inventory(inv_root,
                            include_nonproduction=args.include_nonproduction)
        else:
            inv = inventory(root,
                            include_nonproduction=args.include_nonproduction)
        with open(args.inventory, "w") as fh:
            json.dump(inv, fh, indent=2)
    if args.output:
        with open(args.output, "w") as fh:
            json.dump(findings, fh, indent=2)
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        print(f"[ok] {len(findings)} source findings")
        if inv is not None:
            print(f"[inventory] {len(inv['entrypoints'])} entrypoint(s), "
                  f"{len(inv['input_sources'])} input source site(s), "
                  f"{len(inv['defense_catalog'])} defense site(s)")
        for f in findings[:20]:
            print(f"  [{f['severity']}] {f['file']}:{f['line']} {f['title']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

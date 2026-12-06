#!/usr/bin/env python3
"""exposure.py - exposure score with an explicit known-weight floor.

The score combines four normalized signals:

    internet_exposure      30%
    exploitable_evidence   30%
    credential_exposure    25%
    business_criticality   15%

Missing evidence is never treated as safety: the score is renormalized only
across inputs that are actually known, coverage and confidence are reported
separately, and the result refuses to score when less than 50% of the total
weight is known.

Signals may be raw numbers in [0, 1] or ``{"value": 0..1, "confidence": 0..1}``.
"""
from __future__ import annotations

import argparse
import json
import sys

WEIGHTS = {
    "internet_exposure": 0.30,
    "exploitable_evidence": 0.30,
    "credential_exposure": 0.25,
    "business_criticality": 0.15,
}
KNOWN_FLOOR = 0.50

SEVERITY_VALUE = {
    "CRITICAL": 1.0,
    "HIGH": 0.8,
    "MEDIUM": 0.5,
    "LOW": 0.25,
    "INFO": 0.05,
}
EXPLOITABLE_CLASSES = {
    "access-control", "auth-bypass", "jwt", "sqli", "xss", "ssrf",
    "command-injection", "deserialization", "path-traversal", "race",
    "open-redirect", "mass-assignment", "vulnerable-component",
}
CREDENTIAL_CLASSES = {"credential", "jwt", "exposure"}


def _signal(value, confidence=1.0):
    if isinstance(value, dict):
        confidence = value.get("confidence", confidence)
        value = value.get("value")
    try:
        value = max(0.0, min(1.0, float(value)))
        confidence = max(0.0, min(1.0, float(confidence)))
    except (TypeError, ValueError):
        return None
    return {"value": value, "confidence": confidence}


def _band(normalized):
    if normalized >= 0.85:
        return "critical"
    if normalized >= 0.65:
        return "high"
    if normalized >= 0.40:
        return "medium"
    if normalized > 0:
        return "low"
    return "none"


def score(signals):
    """Return a scored result, or an explicit insufficient-data result."""
    normalized_signals = {}
    for name in WEIGHTS:
        if name not in signals:
            continue
        signal = _signal(signals[name])
        if signal is None:
            continue
        normalized_signals[name] = signal

    total_weight = sum(WEIGHTS.values())
    known_weight = sum(WEIGHTS[name] for name in normalized_signals)
    coverage = known_weight / total_weight if total_weight else 0.0
    missing = [name for name in WEIGHTS if name not in normalized_signals]
    result = {
        "signals": normalized_signals,
        "known_weight": round(known_weight, 4),
        "coverage": round(coverage, 4),
        "missing": missing,
    }

    if known_weight + 1e-9 < KNOWN_FLOOR:
        result.update({
            "status": "insufficient-data",
            "score": None,
            "normalized": None,
            "confidence": None,
            "band": None,
            "reason": (f"known weight {known_weight:.0%} is below the "
                       f"{KNOWN_FLOOR:.0%} floor; missing evidence is not safety"),
        })
        return result

    weighted_value = sum(WEIGHTS[name] * signal["value"]
                         for name, signal in normalized_signals.items())
    weighted_conf = sum(WEIGHTS[name] * signal["confidence"]
                        for name, signal in normalized_signals.items())
    normalized = weighted_value / known_weight
    confidence = (weighted_conf / known_weight) * coverage
    result.update({
        "status": "scored",
        "score": round(normalized * 100),
        "normalized": round(normalized, 4),
        "confidence": round(confidence, 4),
        "band": _band(normalized),
        "reason": "",
    })
    return result


def signals_from_findings(findings, internet_exposure=None,
                          business_criticality=None, credentials=None):
    """Derive known signals from findings; leave unknowns out on purpose."""
    signals = {}
    confirmed = []
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        if str(finding.get("confidence") or "candidate").lower() == "confirmed":
            confirmed.append(finding)

    exploitable = 0.0
    for finding in confirmed:
        classes = {str(finding.get("class") or "").lower(),
                   str(finding.get("module") or "").lower()}
        if classes & EXPLOITABLE_CLASSES:
            exploitable = max(
                exploitable,
                SEVERITY_VALUE.get(str(finding.get("severity") or "").upper(), 0.0))
    if exploitable:
        signals["exploitable_evidence"] = {
            "value": exploitable, "confidence": 1.0}

    if credentials is not None:
        total = max(1, len(findings or []))
        signals["credential_exposure"] = {
            "value": min(1.0, float(credentials) / total),
            "confidence": 1.0,
        }
    else:
        cred = 0.0
        for finding in findings or []:
            classes = {str(finding.get("class") or "").lower(),
                       str(finding.get("module") or "").lower()}
            if classes & CREDENTIAL_CLASSES:
                cred = max(cred, 0.8)
        if cred:
            signals["credential_exposure"] = {"value": cred, "confidence": 0.8}

    if internet_exposure is not None:
        signals["internet_exposure"] = internet_exposure
    if business_criticality is not None:
        signals["business_criticality"] = business_criticality
    return signals


def render_report_section(result):
    lines = ["## Exposure", ""]
    if not result:
        return "\n".join(lines + ["_Not computed._"])
    if result.get("status") != "scored":
        lines += [
            f"**Status:** {result.get('status', 'unknown')}",
            f"**Coverage:** {result.get('coverage', 0):.0%}",
            f"**Reason:** {result.get('reason', '')}",
            "",
            "Not scored. A partial picture is reported as coverage, not as a "
            "low-risk result.",
            "",
        ]
        if result.get("missing"):
            lines.append(f"**Missing inputs:** {', '.join(result['missing'])}")
            lines.append("")
        return "\n".join(lines).rstrip()

    lines += [
        f"**Score:** {result['score']}/100 ({result['band']})",
        f"**Coverage:** {result['coverage']:.0%} of total weight",
        f"**Confidence:** {result['confidence']:.0%} "
        f"(signal confidence × coverage)",
        "",
        "| Signal | Value | Confidence | Weight |",
        "|--------|-------|------------|--------|",
    ]
    for name, signal in result["signals"].items():
        lines.append(
            f"| {name} | {signal['value']:.2f} | "
            f"{signal['confidence']:.2f} | {WEIGHTS[name]:.0%} |")
    if result.get("missing"):
        lines += ["", f"**Missing inputs:** {', '.join(result['missing'])}"]
    lines.append("")
    return "\n".join(lines).rstrip()


def _load_findings(paths):
    out = []
    for path in paths or []:
        data = json.load(open(path))
        if isinstance(data, dict):
            data = data.get("findings") or data.get("results") or []
        for finding in data:
            if isinstance(finding, dict):
                out.append(finding)
    return out


def _main(argv=None):
    parser = argparse.ArgumentParser(description="Exposure score with coverage.")
    parser.add_argument("--findings", action="append", default=[],
                        help="findings JSON (repeatable)")
    parser.add_argument("--context", help="JSON with internet_exposure / "
                                          "business_criticality / credentials")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("-o", "--out")
    args = parser.parse_args(argv)

    context = {}
    if args.context:
        context = json.load(open(args.context))
    signals = signals_from_findings(
        _load_findings(args.findings),
        internet_exposure=context.get("internet_exposure"),
        business_criticality=context.get("business_criticality"),
        credentials=context.get("credentials"))
    result = score(signals)
    if args.out:
        with open(args.out, "w") as handle:
            json.dump(result, handle, indent=2, sort_keys=True)
        print(f"[ok] wrote {args.out}")
    elif args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(render_report_section(result))
    return 0


if __name__ == "__main__":
    sys.exit(_main())

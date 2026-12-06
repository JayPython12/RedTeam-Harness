#!/usr/bin/env python3
"""cve_correlate.py - technology -> CVE correlation without remote fetches.

Compares technology observations against a caller-supplied CISA KEV snapshot
and optionally joins FIRST EPSS records by CVE ID. No network access.

Match confidence:
    0.95  exact normalized product, or vendor + product
    0.80  multi-token subset match
    0.75  known alias
    0.45  broad single-token match (discovery lead only)

If either supplied feed is stale, every confidence is capped at 0.5 and a
warning is returned. Versions are preserved but never evaluated against
affected-version ranges: KEV does not supply them, so every result is
``verificationStatus: "unverified-candidate"`` and ``versionStatus:
"not-evaluated"``. A match is a lead, not a verified vulnerability.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
MAX_RECORDS = 10_000
MAX_TECHNOLOGIES = 100
DEFAULT_STALE_DAYS = 30

ALIASES = {
    "httpd": "apache http server",
    "apache httpd": "apache http server",
    "apache2": "apache http server",
    "iis": "internet information services",
    "ms iis": "internet information services",
    "microsoft iis": "internet information services",
    "log4j": "apache log4j",
    "log4j2": "apache log4j",
    "spring": "spring framework",
    "springboot": "spring boot",
    "openssh": "openbsd openssh",
    "postgres": "postgresql",
    "mssql": "microsoft sql server",
    "nodejs": "node js",
    "node": "node js",
}


def normalize(value):
    text = str(value or "").lower().replace("&", " and ")
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return " ".join(text.split())


def _tokens(value):
    return set(normalize(value).split())


def _records(feed, name):
    """Accept a list or {records: [...], generatedAt}. Validate size."""
    if feed is None:
        return [], {}
    if isinstance(feed, dict):
        records = feed.get("records")
        meta = {key: feed.get(key) for key in
                ("source", "generatedAt", "generated_at", "date", "version")
                if feed.get(key) is not None}
    else:
        records, meta = feed, {}
    if not isinstance(records, list):
        raise ValueError(f"{name} feed must contain a records list")
    if len(records) > MAX_RECORDS:
        raise ValueError(f"{name} feed exceeds {MAX_RECORDS} records")
    return records, meta


def _parse_time(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _stale(meta, now, max_days):
    if not meta:
        return False, "feed has no generatedAt; staleness not assessed"
    raw = meta.get("generatedAt") or meta.get("generated_at") or meta.get("date")
    if raw is None:
        return False, "feed has no generatedAt; staleness not assessed"
    generated = _parse_time(raw)
    if generated is None:
        return False, "feed timestamp could not be parsed"
    age_days = (now - generated).total_seconds() / 86400
    if age_days > max_days:
        return True, f"feed generated {generated.isoformat()} is {age_days:.0f} days old"
    return False, ""


def _cve(record):
    for key in ("cveID", "cve", "cve_id", "CVE"):
        value = record.get(key)
        if value:
            value = str(value).upper()
            if not CVE_RE.match(value):
                raise ValueError(f"invalid CVE identifier: {value}")
            return value
    raise ValueError("KEV record is missing a CVE identifier")


def _product(record):
    vendor = record.get("vendorProject") or record.get("vendor") or ""
    product = (record.get("product") or record.get("productName")
               or record.get("name") or "")
    return normalize(vendor), normalize(product)


def _match(technology, record):
    """Return (confidence, matched_on) or None."""
    name = normalize(technology.get("name"))
    if not name:
        raise ValueError("technology entry needs a name")
    tokens = _tokens(name)
    vendor, product = _product(record)
    combined = normalize(f"{vendor} {product}")
    canonical_name = ALIASES.get(name, name)
    canonical_product = ALIASES.get(product, product)

    if name == product or (combined and name == combined):
        return 0.95, "exact product/vendor+product"
    if (canonical_name == canonical_product
            or (combined and canonical_name == ALIASES.get(combined, combined))):
        return 0.75, "alias"
    product_tokens = _tokens(product)
    combined_tokens = _tokens(combined)
    if len(tokens) >= 2 and product_tokens and product_tokens <= tokens:
        return 0.80, "multi-token subset"
    if len(tokens) == 1 and tokens & combined_tokens:
        return 0.45, "broad single-token"
    return None


def _epss_index(feed):
    records, meta = _records(feed, "EPSS")
    index = {}
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("EPSS record must be an object")
        cve = None
        for key in ("cve", "cveID", "cve_id"):
            if record.get(key):
                cve = str(record[key]).upper()
                break
        if not cve or not CVE_RE.match(cve):
            raise ValueError("EPSS record has an invalid CVE identifier")
        try:
            value = float(record.get("epss", record.get("score")))
        except (TypeError, ValueError):
            raise ValueError(f"EPSS score for {cve} is not a number")
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"EPSS score for {cve} is outside 0..1")
        percentile = record.get("percentile")
        index[cve] = {
            "epss": round(value, 6),
            "percentile": (round(float(percentile), 6)
                           if percentile is not None else None),
        }
    return index, meta


def correlate(technologies, kev, epss=None, now=None, max_stale_days=30):
    if not isinstance(technologies, list) or not technologies:
        raise ValueError("technologies must be a non-empty list")
    if len(technologies) > MAX_TECHNOLOGIES:
        raise ValueError(f"technologies exceeds {MAX_TECHNOLOGIES} entries")

    kev_records, kev_meta = _records(kev, "KEV")
    for record in kev_records:
        if not isinstance(record, dict):
            raise ValueError("KEV record must be an object")
        _cve(record)
    epss_index, epss_meta = _epss_index(epss)
    now = now or datetime.now(timezone.utc)
    kev_stale, kev_reason = _stale(kev_meta, now, max_stale_days)
    epss_stale, epss_reason = _stale(epss_meta, now, max_stale_days)
    warnings = []
    for reason in (kev_reason, epss_reason):
        if reason:
            warnings.append(reason)
    if kev_stale:
        warnings.append("KEV feed is stale; confidence capped at 0.50")
    if epss_stale:
        warnings.append("EPSS feed is stale; confidence capped at 0.50")
    stale = kev_stale or epss_stale

    best = {}
    for technology in technologies:
        if not isinstance(technology, dict):
            raise ValueError("technology entry must be an object")
        for record in kev_records:
            if not isinstance(record, dict):
                raise ValueError("KEV record must be an object")
            matched = _match(technology, record)
            if not matched:
                continue
            confidence, matched_on = matched
            if stale:
                confidence = min(confidence, 0.50)
            cve = _cve(record)
            candidate = {
                "cve": cve,
                "technology": technology.get("name"),
                "technologyVersion": technology.get("version"),
                "versionStatus": "not-evaluated" if technology.get("version")
                                 else "not-provided",
                "confidence": round(confidence, 2),
                "matchedOn": matched_on,
                "verificationStatus": "unverified-candidate",
                "kev": {
                    "vendorProject": record.get("vendorProject")
                                     or record.get("vendor"),
                    "product": record.get("product")
                               or record.get("productName"),
                    "vulnerabilityName": record.get("vulnerabilityName")
                                         or record.get("name"),
                    "dateAdded": record.get("dateAdded"),
                    "shortDescription": record.get("shortDescription"),
                    "requiredAction": record.get("requiredAction"),
                },
                "epss": epss_index.get(cve),
                "provenance": {
                    "kev": kev_meta or None,
                    "epss": epss_meta or None,
                },
                "warning": ("A KEV match is not proof of exploitability; "
                            "affecting versions are not evaluated"),
            }
            existing = best.get(cve)
            if existing is None or confidence > existing["confidence"]:
                best[cve] = candidate

    results = sorted(best.values(),
                     key=lambda item: (-item["confidence"], item["cve"]))
    return {
        "status": "empty-feed" if not kev_records else "ok",
        "verificationStatus": "unverified-candidate",
        "count": len(results),
        "results": results,
        "warnings": warnings,
        "feeds": {"kev": kev_meta or None, "epss": epss_meta or None},
    }


def render_report_section(result):
    lines = ["## CVE Correlation (unverified candidates)", ""]
    if not result:
        return "\n".join(lines + ["_Not computed._"])
    feeds = result.get("feeds") or {}
    kev = feeds.get("kev") or {}
    lines += [
        f"**KEV snapshot:** {kev.get('source') or '(unspecified)'} "
        f"{kev.get('generatedAt') or kev.get('generated_at') or ''}".rstrip(),
        f"**Matches:** {result.get('count', 0)}",
        f"**Status:** {result.get('status')}",
        "",
    ]
    if result.get("warnings"):
        for warning in result["warnings"]:
            lines.append(f"- {warning}")
        lines.append("")
    results = result.get("results") or []
    if results:
        lines += [
            "| CVE | Technology | Confidence | Matched on | EPSS |",
            "|-----|------------|------------|------------|------|",
        ]
        for item in results:
            epss = item.get("epss") or {}
            lines.append(
                f"| {item['cve']} | {item.get('technology')} "
                f"{item.get('technologyVersion') or ''} | "
                f"{item['confidence']:.2f} | {item.get('matchedOn')} | "
                f"{epss.get('epss', 'n/a')} |")
        lines.append("")
    lines += [
        "A KEV match is a lead, not a verified vulnerability: affected version "
        "ranges are not evaluated, and every row is `unverified-candidate`.",
        "",
    ]
    return "\n".join(lines).rstrip()


def _main(argv=None):
    parser = argparse.ArgumentParser(
        description="Correlate technologies with a local KEV/EPSS snapshot.")
    parser.add_argument("--technologies", required=True,
                        help="JSON list of {name, version?, source?}")
    parser.add_argument("--kev", required=True, help="local KEV JSON snapshot")
    parser.add_argument("--epss", help="optional local EPSS JSON snapshot")
    parser.add_argument("--max-stale-days", type=int,
                        default=DEFAULT_STALE_DAYS)
    parser.add_argument("-o", "--out")
    args = parser.parse_args(argv)

    try:
        technologies = json.load(open(args.technologies))
        kev = json.load(open(args.kev))
        epss = json.load(open(args.epss)) if args.epss else None
        result = correlate(technologies, kev, epss,
                           max_stale_days=args.max_stale_days)
    except (OSError, ValueError, TypeError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    payload = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w") as handle:
            handle.write(payload + "\n")
        print(f"[ok] wrote {args.out} ({result['count']} match(es))")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(_main())

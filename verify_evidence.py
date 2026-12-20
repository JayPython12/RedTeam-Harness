#!/usr/bin/env python3
"""Behavioural tests for evidence.py traffic-bound proving."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import evidence as E  # noqa: E402


def har_entry(url, status, body, method="GET", req_body=""):
    return {
        "startedDateTime": "2026-12-20T00:00:00Z",
        "request": {
            "method": method,
            "url": url,
            "headers": [{"name": "Accept", "value": "application/json"}],
            "postData": {"text": req_body} if req_body else {},
        },
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"text": body},
        },
    }


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        har = d / "capture.har"
        body = '{"order":{"id":42,"owner":"victim","email":"victim@lab.test"}}'
        har.write_text(json.dumps({"log": {"entries": [
            har_entry("http://127.0.0.1:8000/api/orders/42", 200, body),
            har_entry("http://127.0.0.1:8000/api/orders/42", 200,
                      '{"order":{"id":42,"owner":"tester"}}'),
        ]}}))
        ledger = E.EvidenceLedger(d / "evidence")
        ids = ledger.import_har(har)
        check("HAR import stores two content-addressed snapshots",
              len(ids) == 2 and all(ledger.get_traffic(sid) for sid in ids))

        # Hash mismatch fails closed.
        snap_path = ledger.snapshots / f"{ids[0]}.json"
        original = snap_path.read_bytes()
        snap_path.write_bytes(original + b" ")
        tampered = False
        try:
            ledger.get_traffic(ids[0])
        except E.EvidenceError:
            tampered = True
        snap_path.write_bytes(original)
        check("tampered snapshot fails hash verification", tampered)

        # Fact validation + provenance rules.
        short = False
        try:
            ledger.record_fact("observation", "x", evidence="short")
        except E.EvidenceError:
            short = True
        check("fact evidence length enforced", short)

        intel = ledger.record_fact(
            "lead", "third party mentions endpoint", source="third_party_intel",
            confidence="observed", evidence="third-party-says-target-is-here")
        check("third-party intel is downgraded and unverified",
              intel["confidence"] == "inferred"
              and intel["provenance"] == "unverified")
        target_fact = ledger.record_fact(
            "observation", "BOLA response observed", source="target_response",
            confidence="observed", evidence=body, traffic_id=ids[0],
            asset_host="127.0.0.1")
        check("traffic-bound target fact records provenance",
              target_fact["provenance"] == "recorded_activity"
              and target_fact["provenance_activity_id"] == ids[0])
        tool_fact = ledger.record_fact(
            "tool_observation", "independent replay confirmed object exposure",
            source="tool_output", confidence="observed",
            evidence='"owner":"victim"', traffic_id=ids[0],
            asset_host="127.0.0.1")

        # Goal proof rules.
        target_goal_failed = False
        try:
            ledger.prove_goal("G-1", target_fact["id"], "target response alone")
        except E.EvidenceError:
            target_goal_failed = True
        check("target_response fact cannot prove a goal", target_goal_failed)
        proof = ledger.prove_goal("G-1", tool_fact["id"],
                                  "independent tool replay observed the object")
        check("recorded tool fact proves a goal", proof["evidence_kind"] == "fact")

        # Findings and exact traffic binding.
        third_party = False
        try:
            ledger.report_finding("bola", "x", "high", "s",
                                  source="third_party_intel")
        except E.EvidenceError:
            third_party = True
        check("third-party intel cannot become a finding", third_party)

        finding = ledger.report_finding(
            "bola", "Cross-account order read", "high",
            "Tester can read victim order 42", host="127.0.0.1",
            traffic_refs=[ids[0]])
        fid = finding["id"]
        binding = ledger.bind_finding_traffic(
            fid, ids[1], role="verification",
            note="second session replay returns tester view")
        check("binding increments evidence_version",
              binding["evidence_version"] == finding["evidence_version"] + 1)

        stale = False
        try:
            ledger.update_finding_report(
                fid, ['"email":"victim@lab.test"'],
                evidence_version=finding["evidence_version"],
                poe_level="verified")
        except E.EvidenceConflict:
            stale = True
        check("stale evidence_version is rejected", stale)

        version = ledger.get_finding_traffic(fid)["evidence_version"]
        bad_quote = False
        try:
            ledger.update_finding_report(
                fid, ['"role":"admin"'], evidence_version=version)
        except E.EvidenceError:
            bad_quote = True
        check("non-verbatim evidence quote is rejected", bad_quote)

        ledger.update_finding_report(
            fid, ['"email":"victim@lab.test"'], evidence_version=version,
            poe_level="verified", verification="clean second session replay",
            impact="cross-account PII disclosure")
        ok, errors = ledger.verify_finding(fid)
        check("bound finding with verbatim quote verifies", ok and not errors)

        # Adding traffic makes the prior report stale until refreshed.
        ledger.bind_finding_traffic(fid, ids[0], role="baseline")
        ok2, errors2 = ledger.verify_finding(fid)
        check("new binding marks report stale",
              not ok2 and any("stale" in e for e in errors2))

        new_version = ledger.get_finding_traffic(fid)["evidence_version"]
        ledger.update_finding_report(
            fid, ['"email":"victim@lab.test"'], evidence_version=new_version)
        ok3, _ = ledger.verify_finding(fid)
        ledger.set_triage(fid, "false_positive")
        ok4, errors4 = ledger.verify_finding(fid)
        check("triage false_positive blocks proof",
              ok3 and not ok4 and any("false_positive" in e for e in errors4))
        ledger.set_triage(fid, "open")

        finding_proof = ledger.prove_goal("G-2", fid, "verified traffic proof")
        check("verified finding proves a goal",
              finding_proof["evidence_kind"] == "finding")

        # Triage integration gate.
        harness_finding = {
            "id": "F-123", "module": "authz", "severity": "HIGH",
            "title": "Cross-account order read",
            "url": "http://127.0.0.1:8000/api/orders/42",
            "confidence": "confirmed", "evidence": "victim",
            "evidence_id": fid,
        }
        ok5, errors5 = E.verify_traffic_evidence(
            [harness_finding], d / "evidence")
        check("triage evidence gate accepts verified finding",
              ok5 and not errors5)
        bad_finding = dict(harness_finding, evidence_id="FND-missing")
        ok6, errors6 = E.verify_traffic_evidence(
            [bad_finding], d / "evidence")
        check("triage evidence gate rejects missing proof", not ok6 and errors6)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

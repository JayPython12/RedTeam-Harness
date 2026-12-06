#!/usr/bin/env python3
"""provenance.py - where a finding's claim comes from.

Separate from ``confidence`` (how well it was verified), provenance answers
"what backs this claim?":

  tool    a harness probe or replay produced request/response evidence
  import  an external scanner's output (nuclei, bbot) was ingested
  model   model/agent prose only; no tool output
  none    no request, URL, or captured evidence at all

An imported or model-asserted finding is a hypothesis until it is replayed.
This mirrors the evidence-first rule: a finding should say whether it is backed
by tool output, context, or only model reasoning.
"""
from __future__ import annotations

PROVENANCE_RANK = {"tool": 0, "import": 1, "model": 2, "none": 3}
IMPORT_SOURCES = {"nuclei", "bbot", "scanner", "import"}
MODEL_SOURCES = {"model", "llm", "agent", "reasoning"}


def classify(finding):
    """Return one of tool / import / model / none for a finding dict."""
    if not isinstance(finding, dict):
        return "none"
    explicit = str(finding.get("provenance") or "").lower()
    if explicit in PROVENANCE_RANK:
        return explicit
    source = str(finding.get("source") or "").lower()
    module = str(finding.get("module") or "").lower()
    if source in MODEL_SOURCES:
        return "model"
    if source in IMPORT_SOURCES or module in IMPORT_SOURCES:
        return "import"
    request = finding.get("request") or {}
    if (finding.get("url") or request.get("url")
            or finding.get("evidence") or finding.get("response")):
        return "tool"
    return "none"


def worst(*values):
    known = [value for value in values if value in PROVENANCE_RANK]
    if not known:
        return "none"
    return max(known, key=PROVENANCE_RANK.get)


def strongest(*values):
    known = [value for value in values if value in PROVENANCE_RANK]
    if not known:
        return "none"
    return min(known, key=PROVENANCE_RANK.get)


def is_tool_backed(finding):
    return classify(finding) in ("tool", "import")


def label(finding):
    """Human-readable report label."""
    value = classify(finding)
    return {
        "tool": "tool-backed (harness request/replay)",
        "import": "imported scanner output (needs replay)",
        "model": "model-asserted (needs tool evidence)",
        "none": "no evidence",
    }[value]

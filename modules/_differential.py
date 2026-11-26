"""Differential probe helper for SPA-reflection suppression.

The 12 remaining modules (auth, ssrf, injection, api_advanced, infra,
race, bizlogic, deser, oauth, fileupload, cloud, websocket, framework,
protocol) share one false-positive pattern: the SPA reflects the
injected payload back in a 200 OK body, and match-anything detection
reads that as success.

A differential probe sends the same shape of request to an injected
URL and to a benign control URL. If both responses are effectively
identical, the target is reflecting, not executing — suppress.
"""

def differential_probe(session, injected_url, control_url,
                       *, min_body_delta=200, timeout=8):
    """Return (injected_body, control_body) only if they differ
    meaningfully.

    Suppresses when the two bodies are byte-identical, when both are
    empty, or when their length difference is below `min_body_delta`
    (a small diff is usually a reflection of the injected string, not a
    behavioural difference). Returns None to signal suppression.

    NOT YET IMPLEMENTED — this is a stub for the next session. The
    behavioural test to write alongside it:
      - server that reflects both paths identically  -> returns None
      - server that responds differently             -> returns bodies
      - server that 200s the injected path and 404s the control
                                                     -> returns bodies
    """
    raise NotImplementedError(
        "Implement differential_probe. Behavioural test must vary three "
        "cases: reflection (suppress), behavioural difference (fire), "
        "status-code difference (fire). See CONTRIBUTING.md."
    )

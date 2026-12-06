"""Differential probe helper for SPA-reflection suppression.

Fire only when the injected response differs meaningfully from a
benign control response for the same endpoint shape. Reflection
alone is not a finding.
"""

def _normalize(text):
    """Strip the injected payload back out so 'reflected string' doesn't
    count as a difference. Also strip common per-request noise."""
    import re
    if text is None:
        return ""
    # Common noise that appears even on byte-identical responses:
    text = re.sub(r'<meta[^>]+>', '', text, flags=re.I)
    text = re.sub(r'nonce="[^"]*"', 'nonce=""', text)
    text = re.sub(r'csrf[_-]?token["\']?\s*[:=]\s*["\'][^"\']*', 'csrf=""', text, flags=re.I)
    text = re.sub(r'\b[0-9a-f]{8,}\b', '', text)          # uuid/hex ids
    text = re.sub(r'\s+', ' ', text)
    return text.strip()

def differential_probe(session, injected_url, control_url,
                       *, min_body_delta=200, timeout=8,
                       tokens_to_strip=()):
    """Return (injected_body, control_body, delta) when the two responses
    differ meaningfully; return None when the target is reflecting.

    'Meaningfully' = after normalisation and removal of the injected
    tokens, the two bodies differ by more than min_body_delta characters,
    OR the status codes differ, OR the content-types differ.
    """
    try:
        inj = session.get(injected_url, timeout=timeout, allow_redirects=False)
        ctl = session.get(control_url,  timeout=timeout, allow_redirects=False)
    except Exception:
        return None

    if inj.status_code != ctl.status_code:
        return (inj.text, ctl.text,
                abs(len(inj.text) - len(ctl.text)))

    if (inj.headers.get("Content-Type", "").split(";")[0]
            != ctl.headers.get("Content-Type", "").split(";")[0]):
        return (inj.text, ctl.text,
                abs(len(inj.text) - len(ctl.text)))

    inj_n = _normalize(inj.text)
    ctl_n = _normalize(ctl.text)
    for tok in tokens_to_strip:
        inj_n = inj_n.replace(tok, "")
        ctl_n = ctl_n.replace(tok, "")

    delta = abs(len(inj_n) - len(ctl_n))
    if delta < min_body_delta:
        return None
    return (inj.text, ctl.text, delta)

def probe_reachable(session, target_url, timeout=10):
    """Return (ok, reason) — True if target responds, False with a reason otherwise.

    Every module's run() should call this first. Without it, an unreachable
    target produces 0 findings across every module (all requests hit
    ConnectionRefusedError inside try/except and get silently swallowed),
    which is indistinguishable from "scanned and clean".

    Uses HEAD first (cheap); falls back to GET if the server rejects HEAD.
    """
    import requests
    # Normalize: strip trailing slash for the probe, keep original for modules
    probe_url = target_url.rstrip("/")
    try:
        r = session.head(probe_url, timeout=timeout,
                         allow_redirects=False, verify=False)
        return True, f"HEAD {r.status_code}"
    except requests.exceptions.RequestException as e:
        # HEAD may be rejected; try GET
        try:
            r = session.get(probe_url, timeout=timeout,
                            allow_redirects=False, verify=False,
                            stream=True)
            r.close()
            return True, f"GET {r.status_code}"
        except requests.exceptions.RequestException as e2:
            return False, f"{type(e2).__name__}: {e2}"


def unreachable_report(module_name, target_url, reason):
    """Standard output when a module skips due to unreachable target.
    Returns [] so the module's `return` call produces no findings."""
    print(f"\033[1;31m[SKIP]\033[0m {module_name}: target unreachable "
          f"({target_url}) — {reason}", flush=True)
    return []

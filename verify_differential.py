import sys, threading, socket
sys.path.insert(0, ".")
from modules._differential import differential_probe

class FakeSession:
    """Returns a canned response per URL. No network."""
    class R:
        def __init__(self, status, text, ctype="text/html"):
            self.status_code = status
            self.text = text
            self.headers = {"Content-Type": ctype}
    def __init__(self, mapping):
        self.mapping = mapping
    def get(self, url, **kw):
        return self.mapping.get(url, self.R(404, ""))

def run_case(name, inj, ctl, expect_fire):
    s = FakeSession({"inj": inj, "ctl": ctl})
    r = differential_probe(s, "inj", "ctl")
    fired = r is not None
    ok = (fired == expect_fire)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: expected_fire={expect_fire} fired={fired}",
          f"| delta={r[2] if r else '-'}")
    return ok

# 1) SPA reflects both paths identically -> suppress
spa = "HTTP".join(["", "", ""])  # placeholder
spa = "<html><body>SPA shell</body></html>"
p1 = run_case("SPA reflects both identically", FakeSession.R(200, spa), FakeSession.R(200, spa), False)

# 2) Injected path serves real content, control 404s -> fire
p2 = run_case(
    "injected 200 / control 404",
    FakeSession.R(200, "A" * 500, "text/html"),
    FakeSession.R(404, "", "text/html"),
    True)

# 3) Same status, same content-type, body differs by >200 chars -> fire
p3 = run_case(
    "same status, meaningful body delta",
    FakeSession.R(200, "A" * 1000, "text/html"),
    FakeSession.R(200, "A" * 300,  "text/html"),
    True)

# 4) Same status, same ctype, body differs by <200 chars -> suppress
p4 = run_case(
    "same status, trivial body delta",
    FakeSession.R(200, "A" * 500),
    FakeSession.R(200, "A" * 450),
    False)

# 5) Injected token appears in both -> suppress even if body same shape
p5 = run_case(
    "injected token reflected in both",
    FakeSession.R(200, "hello tok-xyz world"),
    FakeSession.R(200, "hello tok-abc world"),
    False)   # delta is 3, below threshold

all_ok = all([p1, p2, p3, p4, p5])
print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES — do not deploy")
sys.exit(0 if all_ok else 1)

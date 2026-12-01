#!/usr/bin/env python3
"""OOB confirmation for XXE, SVG XXE, ImageMagick and Host header."""
import sys
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.injection as I
import modules.fileupload as F

I_CAP, F_CAP = [], []
I.finding = lambda sev, title, url, payload="", evidence="": I_CAP.append((sev, title))
F.finding = lambda sev, title, url, payload="", evidence="": F_CAP.append((sev, title))

class FakeOOB:
    def __init__(self): self.n = 0
    def token(self, label="probe"): self.n += 1; return f"{label}-tok{self.n}"
    def url(self, token): return f"http://fake.oast.test/{token}"
    def host(self, token): return f"{token}.fake.oast.test"
    def wait(self, token, timeout=10): return {"protocol": "http", "raw-request": token}

class Resp:
    status_code = 200
    text = "ok"

class Session:
    def get(self, *a, **k): return Resp()
    def post(self, *a, **k): return Resp()

def main():
    s = Session(); o = FakeOOB()

    I_CAP.clear()
    I.test_xxe("http://target/api", s, oob=o)
    ok1 = any("Blind XXE" in t for _s, t in I_CAP)

    I_CAP.clear()
    I.test_host_header_oob("http://target", s, o)
    ok2 = any("Host header injection confirmed" in t for _s, t in I_CAP)

    I_CAP.clear()
    I.test_xxe_svg_upload("http://target/upload", s, oob=o)
    ok3 = any("SVG XXE confirmed" in t for _s, t in I_CAP)

    F_CAP.clear()
    F.test_svg_xxe_upload("http://target/upload", s, oob=o)
    ok4 = any("SVG XXE confirmed" in t for _s, t in F_CAP)

    F_CAP.clear()
    F.test_imagemagick("http://target/upload", s, oob=o)
    ok5 = any("ImageMagick SSRF confirmed" in t for _s, t in F_CAP)

    checks = [ok1, ok2, ok3, ok4, ok5]
    print(f"[{'PASS' if all(checks) else 'FAIL'}] OOB confirmations: {checks}")
    print("\nRESULT:", "ALL PASS" if all(checks) else "FAILURES")
    return 0 if all(checks) else 1

if __name__ == "__main__":
    sys.exit(main())

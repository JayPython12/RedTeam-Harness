#!/usr/bin/env python3
"""OOB layer + blind SSRF confirmation using a fake interactsh binary."""
import json, os, stat, sys, tempfile, time
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import oob as O
import modules.ssrf as S

CAP = []
S.finding = lambda sev, title, url, payload, evidence="": CAP.append((sev, title, url))

def fake_binary(tmp):
    path = os.path.join(tmp, "interactsh-client")
    with open(path, "w") as fh:
        fh.write("""#!/usr/bin/env python3
import sys,time
a=sys.argv
def val(f): return a[a.index(f)+1]
open(val('-psf'),'w').write('fake.oast.test\\n')
open(val('-o'),'a').close()
while True: time.sleep(0.5)
""")
    os.chmod(path, 0o755)
    return path

def main():
    with tempfile.TemporaryDirectory() as d:
        binp = fake_binary(d)
        o = O.OOB(binary=binp, server="fake", poll=1, workdir=os.path.join(d, "oob"))
        payload = o.start()
        token = o.token("ssrf")
        assert payload == "fake.oast.test"
        item = {"protocol": "http", "unique-id": "x",
                "raw-request": f"GET /{token} HTTP/1.1\r\nHost: fake\r\n\r\n"}
        with open(o.jsonl_path, "a") as fh:
            fh.write(json.dumps(item) + "\n")
        hit = o.wait(token, timeout=4)
        ok1 = bool(hit) and o.url(token).endswith("/" + token)
        o.stop()
        print(f"[{'PASS' if ok1 else 'FAIL'}] oob start/payload/token/wait")

    class FakeOOB:
        def token(self, label="probe"): return "tok123"
        def url(self, token): return f"http://fake.oast.test/{token}"
        def wait(self, token, timeout=10): return {"protocol": "dns", "raw-request": token}

    class Session:
        def get(self, url, **kw): return type("R", (), {"status_code": 200})()

    CAP.clear()
    S.test_blind_ssrf("http://target.test", ["url"], "fake.oast.test", Session(),
                      oob=FakeOOB())
    ok2 = any("Blind SSRF confirmed" in t for _s, t, _u in CAP)
    print(f"[{'PASS' if ok2 else 'FAIL'}] blind SSRF callback -> CRITICAL")

    print("\nRESULT:", "ALL PASS" if ok1 and ok2 else "FAILURES")
    return 0 if ok1 and ok2 else 1

if __name__ == "__main__":
    sys.exit(main())

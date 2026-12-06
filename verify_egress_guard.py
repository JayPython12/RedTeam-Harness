#!/usr/bin/env python3
"""Behavioural tests for DNS/socket/browser/subprocess egress containment."""
import socket
import sys

sys.path.insert(0, ".")
import scope as S


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    original_getaddrinfo = S._ORIG_GETADDRINFO
    original_connect = S._ORIG_CONNECT
    original_connect_ex = S._ORIG_CONNECT_EX
    original_sendto = S._ORIG_SENDTO
    original_sendmsg = S._ORIG_SENDMSG

    def fake_getaddrinfo(host, port, *args, **kwargs):
        mapping = {
            "example.test": "93.184.216.34",
            "rebind.test": "127.0.0.1",
            "evil.test": "93.184.216.34",
        }
        ip = mapping.get(str(host), "93.184.216.34")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    try:
        S._ORIG_GETADDRINFO = fake_getaddrinfo
        sc = S.Scope(in_scope=["example.test", "rebind.test", "127.0.0.1"])
        S.install_guard(sc)

        try:
            S.socket.getaddrinfo("evil.test", 80)
            denied = False
        except S.ScopeViolation:
            denied = True
        check("out-of-scope DNS denied", denied)

        infos = S.socket.getaddrinfo("example.test", 80)
        check("in-scope DNS allowed", infos and infos[0][4][0] == "93.184.216.34")

        try:
            S.socket.getaddrinfo("rebind.test", 80)
            rebind_denied = False
        except S.ScopeViolation:
            rebind_denied = True
        check("private DNS rebind denied", rebind_denied)

        # A private host is allowed only with the explicit lab opt-in.
        S.install_guard(S.Scope(in_scope=["rebind.test"], allow_private=True))
        infos2 = S.socket.getaddrinfo("rebind.test", 80)
        check("allow_private opt-in", infos2 and infos2[0][4][0] == "127.0.0.1")

        S.install_guard(sc)
        S.socket.getaddrinfo("example.test", 80)
        calls = []

        def fake_connect(self, address):
            calls.append(address)

        S._ORIG_CONNECT = fake_connect
        S.socket.socket.connect(object(), ("93.184.216.34", 80))
        check("resolved public connect allowed", calls and calls[-1][0] == "93.184.216.34")

        try:
            S.socket.socket.connect(object(), ("10.0.0.1", 80))
            connect_denied = False
        except S.ScopeViolation:
            connect_denied = True
        check("off-scope IP connect denied", connect_denied)

        S.socket.socket.connect(object(), ("127.0.0.1", 80))
        check("explicit loopback connect allowed", calls[-1][0] == "127.0.0.1")

        # UDP sendto is also scoped.
        sends = []

        def fake_sendto(self, data, *args, **kwargs):
            sends.append(args[-1] if args else kwargs.get("address"))

        S._ORIG_SENDTO = fake_sendto
        S.socket.socket.sendto(object(), b"x", ("127.0.0.1", 53))
        try:
            S.socket.socket.sendto(object(), b"x", ("10.0.0.1", 53))
            send_denied = False
        except S.ScopeViolation:
            send_denied = True
        check("UDP sendto scoped", send_denied and sends[-1][0] == "127.0.0.1")
        S._ORIG_SENDTO = original_sendto

        # Browser request interception helper.
        class FakeRoute:
            def __init__(self):
                self.continued = False
                self.aborted = False

            def continue_(self):
                self.continued = True

            def abort(self):
                self.aborted = True

        class FakeRequest:
            def __init__(self, url):
                self.url = url

        class FakeContext:
            def __init__(self):
                self.handler = None

            def route(self, pattern, handler):
                self.handler = handler

        ctx = FakeContext()
        S.guard_playwright_context(ctx, sc)
        good = FakeRoute()
        ctx.handler(good, FakeRequest("https://example.test/ok"))
        bad = FakeRoute()
        ctx.handler(bad, FakeRequest("https://evil.test/nope"))
        check("browser route allowed/denied",
              good.continued and bad.aborted and not bad.continued)

        # Subprocess argument guard.
        try:
            S.guarded_subprocess_run(["echo", "https://evil.test/x"], scope=sc)
            sub_denied = False
        except S.ScopeViolation:
            sub_denied = True
        check("subprocess out-of-scope denied", sub_denied)
        p = S.guarded_subprocess_run(
            [sys.executable, "-c", "print('ok')"], scope=sc,
            capture_output=True, text=True)
        check("subprocess in-scope/binary allowed", p.returncode == 0)

        # Explicit target declaration for binaries whose traffic Python cannot
        # observe (recon passes these).
        p2 = S.guarded_subprocess_run(
            [sys.executable, "-c", "print('ok')"], scope=sc,
            targets=["example.test"], capture_output=True, text=True)
        check("declared subprocess targets allowed", p2.returncode == 0)
        try:
            S.guarded_subprocess_run(
                [sys.executable, "-c", "print('bad')"], scope=sc,
                targets=["evil.test"], capture_output=True, text=True)
            declared_denied = False
        except S.ScopeViolation:
            declared_denied = True
        check("declared out-of-scope target denied", declared_denied)

        # Recon staging files are filtered before external tools read them.
        import tempfile
        from pathlib import Path
        import modules.recon as recon
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "hosts.txt"
            path.write_text("example.test\nevil.test\n10.0.0.1\n")
            kept = recon._filter_file(path)
            check("recon staging file filtered",
                  kept == ["example.test"] and
                  path.read_text().strip() == "example.test")

        # Stop checker aborts at the DNS boundary.
        def _stop():
            raise RuntimeError("operator stop")

        S.set_stop_checker(_stop)
        try:
            S.socket.getaddrinfo("example.test", 80)
            stop_ok = False
        except RuntimeError:
            stop_ok = True
        check("stop checker aborts egress", stop_ok)
        S.set_stop_checker(None)

        S._ORIG_GETADDRINFO = original_getaddrinfo
        S._ORIG_CONNECT = original_connect
        S._ORIG_CONNECT_EX = original_connect_ex
        S._ORIG_SENDTO = original_sendto
        S._ORIG_SENDMSG = original_sendmsg
        S.uninstall_guard()
        check("uninstall restores socket layer",
              S.socket.getaddrinfo is original_getaddrinfo)
    finally:
        S._ORIG_GETADDRINFO = original_getaddrinfo
        S._ORIG_CONNECT = original_connect
        S._ORIG_CONNECT_EX = original_connect_ex
        S._ORIG_SENDTO = original_sendto
        S._ORIG_SENDMSG = original_sendmsg
        S.uninstall_guard()

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

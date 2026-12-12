#!/usr/bin/env python3
"""Behavioural tests for modules/cors.py.

Fixtures:
  none      - no CORS headers                          -> no findings
  reflect   - ACAO: <Origin>, ACAC: true, Set-Cookie   -> CRITICAL
  wildcard  - ACAO: *, ACAC: true, Set-Cookie          -> CRITICAL
  publicref - ACAO: <Origin>, ACAC: true, no cookie    -> LOW
  nocreds   - ACAO: <Origin>, no ACAC                  -> MEDIUM
"""
import importlib
import io
import contextlib
import socket
import sys
import threading

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.cors as C  # noqa: E402
importlib.reload(C)

captured = []
C.finding = lambda sev, title, url, origin, evidence="": \
    captured.append((sev, title, url, origin))


class Server:
    def __init__(self, mode):
        self.mode = mode
        self._stop = False
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                if self._stop:
                    return
                continue
            try:
                c.settimeout(1.0)
                req = c.recv(65535).decode("latin-1", "replace")
                parts = req.split(" ")
                method = parts[0] if parts else ""
                path = parts[1].split("?")[0] if len(parts) > 1 else "/"
                origin = None
                for line in req.split("\r\n"):
                    if line.lower().startswith("origin:"):
                        origin = line.split(":", 1)[1].strip()
                        break
                hdrs = ["HTTP/1.1 200 OK", "Content-Type: application/json",
                        "Connection: close"]
                reflect = (self.mode == "reflect") or (
                    self.mode == "seeded" and path.startswith("/api/reflect"))
                if reflect and origin:
                    hdrs += [f"Access-Control-Allow-Origin: {origin}",
                             "Access-Control-Allow-Credentials: true"]
                    if self.mode in ("reflect", "seeded"):
                        hdrs.append("Set-Cookie: sid=test; Path=/")
                elif self.mode == "publicref" and origin:
                    hdrs += [f"Access-Control-Allow-Origin: {origin}",
                             "Access-Control-Allow-Credentials: true"]
                elif self.mode == "wildcard":
                    hdrs += ["Access-Control-Allow-Origin: *",
                             "Access-Control-Allow-Credentials: true",
                             "Set-Cookie: sid=test; Path=/"]
                elif self.mode == "publicwild":
                    hdrs += ["Access-Control-Allow-Origin: *",
                             "Access-Control-Allow-Credentials: true"]
                elif self.mode == "nocreds" and origin:
                    hdrs += [f"Access-Control-Allow-Origin: {origin}"]
                body = b'{"ok":true}'
                hdrs.append(f"Content-Length: {len(body)}")
                c.sendall(("\r\n".join(hdrs) + "\r\n\r\n").encode()
                          + (b"" if method == "HEAD" else body))
            except Exception:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def run_case(name, mode, check, endpoints=None):
    captured.clear()
    s = Server(mode)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            C.run([f"http://127.0.0.1:{s.port}/"], auth_token=None, deep=False,
                  endpoints=endpoints)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        s.close()
    sevs = [c[0] for c in captured]
    ok = check(sevs, captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings "
          f"{sevs[:4]}")
    return ok


def main():
    results = [
        run_case("benign: no CORS headers", "none", lambda s, c: len(s) == 0),
        run_case("reflected origin + credentials + cookie", "reflect",
                 lambda s, c: "CRITICAL" in s),
        run_case("reflected origin + credentials, public/no cookie",
                 "publicref",
                 lambda s, c: "LOW" in s and "CRITICAL" not in s
                 and "HIGH" not in s),
        run_case("wildcard + credentials + cookie", "wildcard",
                 lambda s, c: "CRITICAL" in s),
        run_case("wildcard + credentials, public/no cookie", "publicwild",
                 lambda s, c: "LOW" in s and "CRITICAL" not in s),
        run_case("reflected origin, no credentials", "nocreds",
                 lambda s, c: "MEDIUM" in s),
        run_case("seeded: endpoint not supplied -> silent", "seeded",
                 lambda s, c: len(s) == 0),
        run_case("seeded: /api/reflect supplied -> CRITICAL", "seeded",
                 lambda s, c: "CRITICAL" in s, endpoints=["/api/reflect"]),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

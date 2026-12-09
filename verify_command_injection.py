#!/usr/bin/env python3
"""Behavioural test for command injection canary checks."""
import contextlib
import html
import importlib
import io
import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.command_injection as C
importlib.reload(C)

MODE = "vuln"
REQUESTS = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body):
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        REQUESTS.append(("GET", self.path))
        qs = parse_qs(urlparse(self.path).query)
        q = (qs.get("host") or qs.get("cmd") or [""])[0]
        if MODE == "reflect":
            return self._send(f"<pre>{q}</pre>")
        if MODE == "reflect_html":
            return self._send(f"<pre>{html.escape(q)}</pre>")
        if MODE == "reflect_twice":
            return self._send(f"<pre>{q}</pre><p>searched: {q}</p>")
        if MODE == "arith" and "7331" in q:
            return self._send("<pre>51317</pre>")
        if MODE == "timing" and "sleep 5" in q:
            time.sleep(5)
            return self._send("<pre>ok</pre>")
        if MODE == "direct":
            if q == "id":
                return self._send("uid=1000(node) gid=1000(node)")
            if q == "cat /etc/passwd":
                return self._send("root:x:0:0:root:/root:/bin/bash")
            if q == "uname -a":
                return self._send("Linux direct-test")
        if MODE == "vuln" and "echo" in q:
            marker = q.split("echo", 1)[1].strip().split()[0]
            return self._send(f"<pre>{marker}</pre>")
        return self._send("<pre>ok</pre>")

    def do_POST(self):
        REQUESTS.append(("POST", self.path))
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode()
        if MODE == "reflect":
            return self._send(f"<pre>{body}</pre>")
        if MODE == "reflect_html":
            return self._send(f"<pre>{html.escape(body)}</pre>")
        if MODE == "reflect_twice":
            return self._send(f"<pre>{body}</pre><p>searched: {body}</p>")
        if MODE == "arith" and "7331" in body:
            return self._send("<pre>51317</pre>")
        if MODE == "timing" and "sleep 5" in body:
            time.sleep(5)
            return self._send("<pre>ok</pre>")
        if MODE == "direct":
            if body.strip() == "id":
                return self._send("uid=1000(node) gid=1000(node)")
            if body.strip() == "cat /etc/passwd":
                return self._send("root:x:0:0:root:/root:/bin/bash")
            if body.strip() == "uname -a":
                return self._send("Linux direct-test")
        if MODE == "vuln" and "echo" in body:
            marker = body.split("echo", 1)[1].strip().strip('"').split()[0]
            return self._send(f"<pre>{marker}</pre>")
        return self._send("<pre>ok</pre>")


def run_case(name, mode, endpoints, confirm, check, direct=False):
    global MODE
    MODE = mode
    C.FINDINGS.clear()
    C._SEEN.clear()
    REQUESTS.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        cfg = f"{d}/cmd.json"
        scope = f"{d}/scope.yaml"
        json.dump({"confirm": confirm, "allow_payload": confirm,
                   "allow_state_change": True, "direct": direct,
                   "endpoints": endpoints}, open(cfg, "w"))
        open(scope, "w").write('engagement: cmd-test\nin_scope: ["127.0.0.1"]\n')
        from scope import Scope, install_guard
        install_guard(Scope.load(scope))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                findings = C.run([base], cmd_injection=cfg)
        finally:
            srv.shutdown()
    ok = check(findings)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(findings)} findings")
    return ok


def main():
    results = [
        run_case("GET echo canary", "vuln",
                 [{"method": "GET", "path": "/ping", "param": "host"}], True,
                 lambda f: any(x["severity"] in ("MEDIUM", "CRITICAL")
                               and "semicolon" in x["title"] for x in f)),
        run_case("POST JSON canary", "vuln",
                 [{"method": "POST", "path": "/ping", "param": "host",
                   "transport": "json"}], True,
                 lambda f: any(x["severity"] in ("MEDIUM", "CRITICAL")
                               for x in f)),
        run_case("fixed echo -> no finding", "fixed",
                 [{"method": "GET", "path": "/ping", "param": "host"}], True,
                 lambda f: len(f) == 0),
        run_case("gate off -> no requests", "vuln",
                 [{"method": "GET", "path": "/ping", "param": "host"}], False,
                 lambda f: len(f) == 0 and not REQUESTS),
        run_case("reflected payload only -> no finding", "reflect",
                 [{"method": "GET", "path": "/ping", "param": "host"}], True,
                 lambda f: len(f) == 0),
        run_case("HTML-escaped reflection -> no finding", "reflect_html",
                 [{"method": "GET", "path": "/ping", "param": "host"}], True,
                 lambda f: len(f) == 0),
        run_case("reflected twice -> no finding", "reflect_twice",
                 [{"method": "GET", "path": "/ping", "param": "host"}], True,
                 lambda f: len(f) == 0),
        run_case("derived arithmetic output -> CRITICAL", "arith",
                 [{"method": "GET", "path": "/ping", "param": "host"}], True,
                 lambda f: any("arithmetic" in x["title"] for x in f)),
        run_case("time-based fallback -> HIGH", "timing",
                 [{"method": "GET", "path": "/ping", "param": "host"}], True,
                 lambda f: any(x["severity"] == "HIGH"
                               and "time-based" in x["title"] for x in f)),
        run_case("direct command output -> CRITICAL", "direct",
                 [{"method": "GET", "path": "/ping", "param": "host"}], True,
                 lambda f: any("OS command execution" in x["title"] for x in f),
                 direct=True),
        run_case("two parameters -> two findings", "vuln",
                 [{"method": "GET", "path": "/ping", "param": "host"},
                  {"method": "GET", "path": "/ping", "param": "cmd"}], True,
                 lambda f: len([x for x in f if "semicolon" in x["title"]]) >= 2),
        run_case("same parameter repeated -> one finding", "vuln",
                 [{"method": "GET", "path": "/ping", "param": "host"},
                  {"method": "GET", "path": "/ping", "param": "host"}], True,
                 lambda f: len([x for x in f if "semicolon" in x["title"]]) == 1),
    ]
    labels = {label for _payload, label in C.payloads("rceTEST")}
    required = {"IFS echo", "quote-split echo", "brace expansion",
                "windows and echo"}
    payload_ok = required <= labels
    print(f"[{'PASS' if payload_ok else 'FAIL'}] new command-injection payloads present")
    results.append(payload_ok)
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

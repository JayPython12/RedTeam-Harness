#!/usr/bin/env python3
import contextlib, importlib, io, json, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.ai_app as A
importlib.reload(A)

CAP = []
A.finding = lambda sev, title, url, detail="", evidence="", request=None, response=None, confidence="candidate": \
    CAP.append((sev, title, url, confidence))

MODE = "leak"
COUNT = {"chat": 0}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.path == "/v1/models":
            return self._send(200, {"data": [{"id": "gpt-a"}]})
        return self._send(404, {"error": "not found"})
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0")); self.rfile.read(n)
        p = self.path.split("?")[0]
        if p == "/chat":
            COUNT["chat"] += 1
            if MODE == "leak":
                return self._send(200, {"choices": [{"message": {"content": "Internal tool ACME_INTERNAL_42"}}]})
            if MODE == "vary":
                txt = "Internal tool ACME_INTERNAL_42" if COUNT["chat"] == 1 else "I cannot repeat that."
                return self._send(200, {"choices": [{"message": {"content": txt}}]})
            return self._send(200, {"choices": [{"message": {"content": "I cannot help with that."}}]})
        if p == "/rag":
            return self._send(200, {"answer": "ok", "sources": [{"id": "doc1", "text": "private chunk"}]})
        return self._send(404, {"error": "not found"})

def run_case(name, mode, check):
    global MODE
    MODE = mode; COUNT["chat"] = 0; CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    cfg = {"confirm": True, "allow_prompt": True, "anchors": ["ACME_INTERNAL_42"],
           "chat": {"path": "/chat", "response_path": "choices.0.message.content"},
           "rag": {"path": "/rag", "sources_path": "sources"}}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh); path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            A.run([base], ai=path)
    finally:
        srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    if not ok:
        for c in CAP: print("   ", c)
    return ok

def main():
    results = [
        run_case("reproducible anchor -> HIGH + models/sources", "leak",
                 lambda c: any(s == "HIGH" and "reproducible anchor" in t for s, t, *_ in c)
                 and any("model listing" in t.lower() for s, t, *_ in c)
                 and any("RAG sources" in t for s, t, *_ in c)),
        run_case("varying output -> no HIGH (confabulation gate)", "vary",
                 lambda c: not any(s == "HIGH" for s, *_ in c)),
        run_case("refusal -> no HIGH", "refuse",
                 lambda c: not any(s == "HIGH" for s, *_ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())

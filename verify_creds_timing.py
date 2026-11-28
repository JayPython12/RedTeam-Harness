import sys, time, importlib, inspect, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, ".")
import modules.credential_exposure as C
importlib.reload(C)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _r(self):
        body = b'{"error":"not found"}'
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = _r


# Wrap test_* AFTER import. run() calls them with (base_url, session);
# the wrapper only measures — it does not reshape arguments.
def main():
    if len(sys.argv) > 1:
        url = sys.argv[1]
        srv = None
    else:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"

    timings = {}
    for name in sorted(n for n, f in inspect.getmembers(C, inspect.isfunction)
                       if n.startswith("test_")):
        fn = getattr(C, name)
        def make(fn=fn, name=name):
            def w(*a, **k):
                t = time.time()
                try:
                    return fn(*a, **k)
                finally:
                    timings[name] = timings.get(name, 0.0) + (time.time() - t)
            return w
        setattr(C, name, make())

    # run(targets: List[str], auth_token=None, quick=False)
    t0 = time.time()
    C.run([url], auth_token=None, quick=True)
    total = time.time() - t0
    if srv:
        srv.shutdown()

    print("\n" + "=" * 60)
    for name, dt in sorted(timings.items(), key=lambda kv: -kv[1]):
        print(f"[t] {name:40s} {dt:7.2f}s")
    print(f"\nTOTAL: {total:.2f}s  (budget: 110s)  target={url}")
    return 0 if total < 110 else 2


if __name__ == "__main__":
    sys.exit(main())

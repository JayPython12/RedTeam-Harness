#!/usr/bin/env python3
"""Behavioural tests for WebSocket authz, fuzz, frame, and CSWSH depth."""
import sys

sys.path.insert(0, ".")
import modules.websocket_attacks as W

captured = []


class FakeSock:
    def __init__(self, role="owner", replies=None):
        self.role = role
        self.replies = list(replies or [])
        self.sent = []
        self.closed = False

    def close(self):
        self.closed = True


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    orig = {
        "finding": W.finding,
        "handshake": W.raw_ws_handshake,
        "send": W.send_ws_frame,
        "recv": W.recv_ws_frame,
    }
    W.finding = lambda sev, title, url, detail="", evidence="": \
        captured.append((sev, title, url, detail, evidence))

    try:
        def fake_handshake(host, port, path, headers=None, use_ssl=False,
                           timeout=10):
            headers = headers or {}
            role = "tester" if "tester" in headers.get("Cookie", "") else "owner"
            replies = {
                "tester": [b'{"data":"secret"}'],
                "owner": [b'{"data":"secret","owner":true}'],
            }[role]
            return FakeSock(role, replies), {}

        def fake_send(sock, payload, **kwargs):
            sock.sent.append((payload, kwargs))

        def fake_recv(sock, timeout=3):
            return sock.replies.pop(0) if sock.replies else None

        W.raw_ws_handshake = fake_handshake
        W.send_ws_frame = fake_send
        W.recv_ws_frame = fake_recv

        captured.clear()
        W.test_message_authz(
            "ws://example.test/ws",
            {"owner": {"headers": {"Cookie": "owner=1"}},
             "tester": {"headers": {"Cookie": "tester=1"}},
             "messages": [{"type": "read"}]})
        check("per-message authz detected",
              any("per-message authorization" in title for _, title, *_ in captured))

        captured.clear()
        W.raw_ws_handshake = lambda *a, **k: (FakeSock("owner", [b"Traceback: boom"]), {})
        W.test_message_fuzz("ws://example.test/ws", None)
        check("error/stack disclosure detected",
              any("stack disclosure" in title for _, title, *_ in captured))

        captured.clear()
        W.raw_ws_handshake = lambda *a, **k: (FakeSock("owner", [b"ok"]), {})
        W.test_frame_validation("ws://example.test/ws", None)
        titles = [title for _, title, *_ in captured]
        check("unmasked frame accepted", any("unmasked" in t for t in titles))
        check("RSV frame accepted", any("RSV" in t for t in titles))

        captured.clear()
        seen_headers = {}

        def cswsh_handshake(host, port, path, headers=None, use_ssl=False,
                            timeout=10):
            seen_headers.update(headers or {})
            return FakeSock("owner", [b"hello"]), {}

        W.raw_ws_handshake = cswsh_handshake
        session = W.requests.Session() if hasattr(W, "requests") else None
        if session is not None:
            session.headers["Authorization"] = "Bearer test-token"
            W.test_cswsh("ws://example.test/ws", session)
            check("CSWSH uses session auth headers",
                  seen_headers.get("Authorization") == "Bearer test-token" and
                  seen_headers.get("Origin") == "https://evil.com" and
                  any("CSWSH" in title for _, title, *_ in captured))

        # Safe replay messages are selected unless the config opts into action
        # messages.
        check("safe messages default",
              not any("transfer" in str(m) for m in W.SAFE_MESSAGES))
        check("action messages require explicit config",
              any("transfer" in str(m) for m in W.ACTION_MESSAGES))
        check("ws config loader",
              W.load_ws_config({"endpoints": ["/ws"]}).get("endpoints") == ["/ws"])
    finally:
        W.finding = orig["finding"]
        W.raw_ws_handshake = orig["handshake"]
        W.send_ws_frame = orig["send"]
        W.recv_ws_frame = orig["recv"]

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

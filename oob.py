#!/usr/bin/env python3
"""oob.py - generic out-of-band callback layer backed by interactsh-client.

Usage:
    with OOB(server="oast.pro") as oob:
        token = oob.token("ssrf")
        url = oob.url(token)          # http://<payload>/<token>
        host = oob.host(token)        # <token>.<payload> (DNS)
        ... send url/host as the payload ...
        hit = oob.wait(token, timeout=15)
        if hit: ... confirmed ...

The client is optional: if the binary or registration fails, `start()` raises
and callers degrade to "probe sent, unconfirmed".
"""
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path


class OOBError(RuntimeError):
    pass


class OOB:
    def __init__(self, server="oast.pro", binary=None, poll=1,
                 register_timeout=25, workdir=None):
        self.server = server
        self.binary = binary or os.environ.get("INTERACTSH_CLIENT", "interactsh-client")
        self.poll = max(1, int(poll))
        self.register_timeout = register_timeout
        self.workdir = Path(workdir or tempfile.mkdtemp(prefix="oob-", dir="/tmp/opencode"))
        self.payload_file = self.workdir / "payload.txt"
        self.jsonl_path = self.workdir / "interactions.jsonl"
        self.log_path = self.workdir / "client.log"
        self.payload = None
        self.proc = None
        self._offset = 0

    def start(self):
        self.workdir.mkdir(parents=True, exist_ok=True)
        log = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            [self.binary, "-server", self.server, "-json",
             "-o", str(self.jsonl_path), "-pi", str(self.poll),
             "-ps", "-psf", str(self.payload_file), "-duc"],
            stdout=log, stderr=subprocess.STDOUT, text=True)
        deadline = time.monotonic() + self.register_timeout
        while time.monotonic() < deadline:
            if self.payload_file.exists() and self.payload_file.stat().st_size:
                self.payload = self.payload_file.read_text().strip().splitlines()[0]
                if self.payload:
                    return self.payload
            if self.proc.poll() is not None:
                break
            time.sleep(0.5)
        self.stop()
        raise OOBError(f"interactsh registration failed; see {self.log_path}")

    def token(self, label="probe"):
        safe = "".join(c for c in str(label) if c.isalnum() or c in "-_")[:20]
        return f"{safe}-{secrets.token_hex(6)}"

    def url(self, token):
        if not self.payload:
            raise OOBError("OOB not started")
        return f"http://{self.payload}/{token}"

    def host(self, token):
        if not self.payload:
            raise OOBError("OOB not started")
        return f"{token}.{self.payload}"

    def interactions(self):
        if not self.jsonl_path.exists():
            return []
        out = []
        with open(self.jsonl_path) as fh:
            fh.seek(self._offset)
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:  # noqa: BLE001
                    continue
            self._offset = fh.tell()
        return out

    def wait(self, token, timeout=30):
        needle = str(token).lower()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for item in self.interactions():
                blob = json.dumps(item).lower()
                if needle in blob:
                    return item
            time.sleep(self.poll)
        return None

    def close(self):
        self.stop()

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                self.proc.kill()

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False


if __name__ == "__main__":
    import sys
    with OOB() as o:
        print(o.payload)
        print(o.url("test"))
        print(o.host("test"))

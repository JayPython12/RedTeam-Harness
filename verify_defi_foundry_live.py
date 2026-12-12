#!/usr/bin/env python3
"""Integration check for the bundled Foundry lab.

Copies `examples/labs/defi-foundry` to a temp dir, runs the reentrancy PoC
directly with `forge test`, then starts a temporary Anvil node and confirms
that `defi_poc` drives the same PoC and reports a CRITICAL confirmation.

Skips (exit 0) when `forge`/`anvil` are not installed, so the gate stays
portable across environments.
"""
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent
LAB = ROOT / "examples" / "labs" / "defi-foundry"
MATCH = "test_reentrancyDrainsVault"


def find_tool(name):
    found = shutil.which(name)
    if found:
        return found
    for base in ("~/.config/.foundry/bin", "~/.foundry/bin"):
        candidate = pathlib.Path(base).expanduser() / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_rpc(base_url, timeout=10.0):
    import requests

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            resp = requests.post(
                base_url,
                json={"jsonrpc": "2.0", "id": 1, "method": "eth_chainId",
                      "params": []},
                timeout=1,
            )
            if resp.ok:
                return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


def main():
    forge = find_tool("forge")
    anvil = find_tool("anvil")
    if not forge or not anvil:
        print("[SKIP] Foundry lab: forge/anvil not installed")
        return 0

    env = dict(os.environ)
    env["PATH"] = (str(pathlib.Path(forge).parent) + os.pathsep
                   + env.get("PATH", ""))
    # defi_poc resolves `forge` via shutil.which in this process, not the
    # subprocess env, so make the found directory visible here too.
    os.environ["PATH"] = env["PATH"]
    proc = None
    with tempfile.TemporaryDirectory() as tmp:
        project = pathlib.Path(tmp) / "defi-foundry"
        shutil.copytree(LAB, project)

        # Run every bundled test: the reentrancy drain and the stale-oracle
        # acceptance both encode their impact as assertions.
        direct = subprocess.run(
            [forge, "test", "-vv"],
            cwd=project, env=env, capture_output=True, text=True, timeout=180,
        )
        if direct.returncode != 0 or "Suite result: ok" not in direct.stdout:
            print("[FAIL] bundled Foundry lab did not pass")
            print((direct.stdout + direct.stderr)[-700:])
            return 1

        port = free_port()
        base = f"http://127.0.0.1:{port}"
        proc = subprocess.Popen(
            [anvil, "--host", "127.0.0.1", "--port", str(port), "--silent"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            if not wait_rpc(base):
                print("[FAIL] temporary Anvil did not start")
                return 1

            sys.path.insert(0, str(ROOT))
            sys.path.insert(0, str(ROOT / "modules"))
            os.environ["ALLOW_FOUNDRY"] = "1"
            os.environ["DEFI_POC_PROJECT"] = str(project)
            os.environ["DEFI_POC_MATCH"] = MATCH
            import modules.defi_poc as P  # noqa: E402

            findings = P.run(
                ["0x000000000000000000000000000000000000dEaD"],
                rpc_url=base, attack_types=("reentrancy",),
            )
            ok = any(f.get("severity") == "CRITICAL"
                     and "Foundry PoC succeeded" in f.get("title", "")
                     for f in findings)
        finally:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
            for key in ("ALLOW_FOUNDRY", "DEFI_POC_PROJECT", "DEFI_POC_MATCH"):
                os.environ.pop(key, None)

    print(f"[{'PASS' if ok else 'FAIL'}] defi_poc confirmed bundled Foundry lab exploit")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

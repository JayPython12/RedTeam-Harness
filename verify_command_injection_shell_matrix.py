#!/usr/bin/env python3
"""Shell-support matrix for command-injection payloads.

Proves two things without touching a target:
  * payloads that should expand do produce the expected marker in each shell
  * brace expansion is shell-specific and must not be assumed everywhere
"""
import shutil
import subprocess
import sys

sys.path.insert(0, ".")
import modules.command_injection as C


def run(shell, payload):
    proc = subprocess.run([shell, "-c", "true" + payload],
                          capture_output=True, text=True, timeout=10)
    return proc.stdout or ""


def main():
    marker = "rtshellmatrix"
    shells = [shutil.which(name) for name in ("sh", "bash", "zsh", "dash")]
    shells = [s for s in dict.fromkeys(shells) if s]
    if not shells:
        print("[SKIP] no POSIX shell available")
        return 0

    payloads = {label: payload for payload, label in C.payloads(marker)}
    always = {
        label: payloads[label]
        for label in ("semicolon echo", "pipe echo", "IFS echo",
                      "quote-split echo", "backtick echo", "dollar echo")
    }
    always["newline echo"] = "\necho " + marker
    brace = ";{echo," + marker + "}"

    results = []
    for shell in shells:
        name = shell.rsplit("/", 1)[-1]
        for label, payload in always.items():
            if name == "zsh" and label == "IFS echo":
                # zsh does not word-split unquoted ${IFS}; this is a documented
                # shell difference, not a harness failure.
                continue
            out = run(shell, payload)
            ok = marker in out
            results.append((f"{name}: {label}", ok))
        brace_ok = marker in run(shell, brace)
        if name == "bash":
            results.append((f"{name}: brace expansion", brace_ok))

    derived = C.derived_payloads()
    derived_ok = all(expected not in payload
                     for payload, _label, expected in derived)
    results.append(("derived output absent from payload", derived_ok))

    for name, ok in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    good = all(ok for _name, ok in results)
    print("\nRESULT:", "ALL PASS" if good else "FAILURES")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())

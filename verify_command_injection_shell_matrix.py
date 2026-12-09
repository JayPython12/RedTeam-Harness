#!/usr/bin/env python3
"""Shell-support matrix for command-injection payloads.

Proves two things without touching a target:
  * payloads that should expand do produce the expected marker in each shell
  * brace expansion is shell-position-specific; zsh expands in word position
    but not in command position
"""
import shutil
import subprocess
import sys

sys.path.insert(0, ".")
import modules.command_injection as C


def run(shell, payload):
    proc = subprocess.run([shell, "-c", "true" + payload],
                          capture_output=True, text=True, timeout=10)
    return proc.stdout or "", proc.returncode


def run_cmd(shell, command):
    proc = subprocess.run([shell, "-c", command],
                          capture_output=True, text=True, timeout=10)
    return proc.stdout or "", proc.returncode


def main():
    marker = "rtshellmatrix"
    shells = [shutil.which(name) for name in ("sh", "bash", "zsh", "dash")]
    shells = [s for s in dict.fromkeys(shells) if s]
    if not shells:
        print("[SKIP] no POSIX shell available")
        return 0

    payloads = {label: payload for payload, label in C.payloads(marker)}
    always_labels = ("semicolon echo", "pipe echo", "IFS echo",
                     "parameter IFS echo", "quote-split echo",
                     "backtick echo", "dollar echo", "newline echo")
    missing = set(always_labels) - set(payloads)
    if missing:
        print(f"[FAIL] module is missing payload labels: {sorted(missing)}")
        return 1
    always = {label: payloads[label] for label in always_labels}
    assert "\n" in always["newline echo"] and "%0a" not in always["newline echo"]
    brace = payloads["brace expansion"]

    results = []
    for shell in shells:
        name = shell.rsplit("/", 1)[-1]
        for label, payload in always.items():
            if name == "zsh" and label == "IFS echo":
                # zsh does not word-split unquoted ${IFS}; the parameter form
                # with a literal space still works and is tested below.
                continue
            out, rc = run(shell, payload)
            ok = marker in out and rc == 0
            results.append((f"{shell} ({name}): {label}", ok))
        brace_out, brace_rc = run(shell, brace)
        brace_ok = marker in brace_out and brace_rc == 0
        if name == "bash":
            results.append((f"{shell} ({name}): command-position brace", brace_ok))
        if name in ("bash", "zsh"):
            word_out, word_rc = run_cmd(
                shell, "echo {echo," + marker + "}")
            results.append((f"{shell} ({name}): word-position brace",
                            marker in word_out and word_rc == 0))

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

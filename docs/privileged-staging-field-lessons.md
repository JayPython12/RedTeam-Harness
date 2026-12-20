# Privileged-staging TOCTOU field lessons (2026)

Generalized lessons from an authorized source audit of local/desktop helper
programs. Target identity, vulnerable revisions, and weaponized PoCs are
intentionally omitted while coordinated disclosure is pending. Do not store
target secrets, live PoC payloads, or unreported vendor details here.

## The recurring pattern

A helper performs a privileged action in two phases:

1. an unprivileged phase creates or prepares a file/directory inside a path
   writable by the same user (`mktemp`, `mktemp -d`, `$TMPDIR`, a build/output
   directory under `$HOME`, or a user-generated manifest/config);
2. a privileged phase (`sudo`, `doas`, `pkexec`, a setuid helper, or a root
   service/hook) later consumes that path without proving the content is still
   the content the unprivileged phase intended.

Typical privileged sinks:

- `sudo cp`, `sudo install`, `sudo tee`, `sudo mv`, or `as_root` wrappers using
  a caller-owned source path;
- package-manager configuration and related inputs (`*.conf`, mirrorlists,
  repository metadata, keyrings, hook directories);
- package scriptlets and hooks executed by the privileged package transaction;
- boot/loader config, systemd units/drop-ins, PAM/sudoers fragments, shell
  startup files, or interpreter configuration loaded as root.

Even when the source file is created in a mode-0700 directory, any process
running as the same UID can open and modify it. Directory ownership/mode alone
does not protect against a same-UID attacker.

## Source-audit checklist

1. Map every privilege transition in scripts/services:
   `sudo`, `doas`, `pkexec`, `as_root`, setuid helpers, root systemd units,
   pacman/ALPM hooks, boot/update hooks.
2. Find caller-owned inputs passed to those transitions:
   `mktemp`/`mktemp -d` paths, `/tmp`, `TMPDIR`, `$HOME` files, generated
   manifests, environment-derived paths, symlinks, and configs copied from a
   user-writable staging tree.
3. For each hand-off, check whether root:
   - re-renders the content itself from root-owned templates; or
   - owns the staging directory and creates the file itself; or
   - merely reopens the caller's pathname/content.
   Only the first two avoid a same-UID TOCTOU/confused-deputy condition.
   Descriptor pinning alone helps only if the content was not attacker-mutable
   before the descriptor was opened.
4. Trace what the privileged consumer does with the file next. A copied config
   is high impact when it controls package repositories/signature policy,
   scriptlets/hooks, command paths, or code loaded by root.
5. Check path handling for symlink/TOCTOU gaps: `readlink -f` vs `lstat`,
   root-owned parent checks, atomic rename, `install -T`, and whether a
   privileged process follows an attacker-owned link.
6. Distinguish attack scope precisely:
   - **Same-UID:** attacker process runs as the victim user (standard local
     privilege-escalation precondition). The attacker can race the victim's
     own command, but cannot race another user's staging directory.
   - **Cross-UID:** attacker is a different local user and cannot write the
     victim's 0700 directory; do not claim this without a separate primitive.
7. Record whether user interaction is needed (victim runs the legitimate
   command / approves the normal prompt) versus cached authorization.

## Classification discipline

Score primitives separately, then describe the chain:

- **CWE-367** — Time-of-check Time-of-use (TOCTOU) race on the staged file.
- **CWE-345** — Insufficient verification of data authenticity when a
  privileged consumer trusts attacker-controlled configuration (for example
  disabling package signature checks).
- **CWE-494** — Download/installation of code without integrity verification
  when the privileged transaction executes an unsigned package scriptlet or
  attacker hook.
- State the combined chain impact explicitly (for example, local same-UID
  process → root code execution). Keep CVSS honest: local + user-interaction
  metrics usually cap the base score below 9.0 even when the impact is full
  root compromise; explain why the program rubric may still treat it as
  Critical/High, and do not fabricate a Critical CVSS score.

## Safe reproduction protocol

- Stub `sudo`/privileged consumers so nothing on the host (`/etc`, `/boot`,
  package databases, bootloader, services) is modified.
- Exercise the real first-party entry point where possible (the user-facing
  command/channel-switch/menu action), not only an isolated helper function.
- Use a fresh random nonce per run and show it in all required places:
  1. attacker-side expectation,
  2. generated artifact/scriptlet/hook content,
  3. root-context execution marker and an explicit nonce match.
- Prefer a no-artificial-delay run to show the race is practical with cached
  authorization; report win count (for example 10/10) and do not rely on a
  contrived sleep unless clearly labeled.
- Capture for every `.out`:
  - UTC start/completion timestamps;
  - exact command invocation and environment;
  - target commit/archive/file hashes;
  - captured privileged output/config and marker nonce.
- Keep exploit payloads inert: create a randomized marker file under the
  sandbox, never a reverse shell, persistence, or destructive action.

## Reporting checklist

- State the exact revision and date checked.
- Separate primitives (a)/(b)/(c), then present the combined chain in one
  clear paragraph.
- State same-UID precondition explicitly so triage does not have to ask.
- Include a proposed coordinated-disclosure timeline and keep PoCs private
  until the report is triaged/fixed.

## Harness follow-up ideas

- Extend `src_audit.py` rules for `mktemp`/temp paths passed to privileged
  copy/install/tee commands, and for package-manager configs consumed by root
  transactions (candidate-only; manual verification required).
- Do not auto-run exploit payloads; keep the safe stubbed-sudo/no-delay trial
  pattern for case evidence.

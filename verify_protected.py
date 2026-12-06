#!/usr/bin/env python3
"""Behavioural tests for protected local paths and safe cleanup."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import cleanup
import protected


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    check("cases protected", protected.is_protected("cases/example/artifact.md"))
    check("reports protected",
          protected.is_protected("output/reports/report_1.md"))
    check("audit protected", protected.is_protected("output/audit.jsonl"))
    check("env protected", protected.is_protected(".env"))
    check("tokens protected", protected.is_protected("tokens1.json"))
    check("manifest protected", protected.is_protected("protected_paths.txt"))
    check("readme not protected", not protected.is_protected("README.md"))

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        file = d / "scratch.txt"
        file.write_text("x")
        check("unprotected file readable", not protected.is_protected(
            file, patterns=["keep.txt"]))
        protected.safe_unlink(file, patterns=["keep.txt"])
        check("unprotected file deleted", not file.exists())

        keep = d / "keep.txt"
        keep.write_text("keep")
        check("custom pattern protected", protected.is_protected(
            keep, patterns=["keep.txt"]))
        try:
            protected.safe_unlink(keep, patterns=["keep.txt"])
            denied = False
        except protected.ProtectedPathError:
            denied = True
        check("protected file refused", denied and keep.exists())
        protected.safe_unlink(keep, force=True, confirm=True,
                              patterns=["keep.txt"])
        check("force+confirm deletes protected", not keep.exists())

        folder = d / "keepdir"
        folder.mkdir()
        (folder / "artifact").write_text("x")
        try:
            protected.safe_unlink(folder, patterns=["keepdir"])
            dir_denied = False
        except protected.ProtectedPathError:
            dir_denied = True
        check("protected directory refused", dir_denied and folder.exists())
        protected.safe_unlink(folder, force=True, confirm=True,
                              recursive=True, patterns=["keepdir"])
        check("force+confirm recursive delete", not folder.exists())

        rc1 = cleanup._main(["--path", str(d / "missing"), "--json"])
        check("cleanup dry-run CLI", rc1 == 0)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

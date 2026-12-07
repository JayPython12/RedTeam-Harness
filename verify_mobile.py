#!/usr/bin/env python3
"""Behavioural tests for the offline mobile package analyzer."""
import json
import plistlib
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, ".")
import modules.mobile as M


def _string_pool(strings):
    offsets = []
    data = b""
    for text in strings:
        offsets.append(len(data))
        encoded = text.encode("utf-16le")
        data += struct.pack("<H", len(text)) + encoded + b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    header_size = 0x1C
    strings_start = header_size + 4 * len(strings)
    size = strings_start + len(data)
    chunk = struct.pack("<HHIIIIII", 0x0001, header_size, size,
                        len(strings), 0, 0, strings_start, 0)
    chunk += struct.pack(f"<{len(offsets)}I", *offsets)
    chunk += data
    assert len(chunk) == size
    return chunk


def build_axml(elements):
    strings = []

    def index(value):
        if value not in strings:
            strings.append(value)
        return strings.index(value)

    for element in elements:
        index(element[1])
        if element[0] == "start":
            for name, value, dtype in element[2]:
                index(name)
                if dtype == "str":
                    index(str(value))

    pool = _string_pool(strings)
    chunks = []
    for element in elements:
        if element[0] == "start":
            tag, attrs = element[1], element[2]
            attr_data = b""
            for name, value, dtype in attrs:
                if dtype == "str":
                    raw = index(str(value))
                    attr_data += struct.pack("<III", 0xFFFFFFFF, index(name), raw)
                    attr_data += struct.pack("<HBBI", 8, 0, 0x03, raw)
                elif dtype == "bool":
                    attr_data += struct.pack("<III", 0xFFFFFFFF, index(name),
                                             0xFFFFFFFF)
                    attr_data += struct.pack("<HBBI", 8, 0, 0x12,
                                             1 if value else 0)
                else:
                    attr_data += struct.pack("<III", 0xFFFFFFFF, index(name),
                                             0xFFFFFFFF)
                    attr_data += struct.pack("<HBBI", 8, 0, 0x10, int(value))
            size = 36 + len(attr_data)
            chunk = struct.pack("<HHI", 0x0102, 0x0010, size)
            chunk += struct.pack("<II", 1, 0xFFFFFFFF)
            chunk += struct.pack("<II", 0xFFFFFFFF, index(tag))
            chunk += struct.pack("<HHHHHH", 0x0014, 0x0014, len(attrs), 0, 0, 0)
            chunk += attr_data
            assert len(chunk) == size
            chunks.append(chunk)
        else:
            tag = element[1]
            chunk = struct.pack("<HHI", 0x0103, 0x0010, 24)
            chunk += struct.pack("<II", 1, 0xFFFFFFFF)
            chunk += struct.pack("<II", 0xFFFFFFFF, index(tag))
            assert len(chunk) == 24
            chunks.append(chunk)

    total = 8 + len(pool) + sum(len(c) for c in chunks)
    return struct.pack("<HHI", 0x0003, 0x0008, total) + pool + b"".join(chunks)


MANIFEST = [
    ("start", "manifest", [("package", "com.example.app", "str")]),
    ("start", "uses-permission", [("name", "android.permission.INTERNET", "str")]),
    ("end", "uses-permission"),
    ("start", "application", [("debuggable", True, "bool"),
                              ("allowBackup", True, "bool"),
                              ("usesCleartextTraffic", True, "bool")]),
    ("start", "activity", [("name", ".MainActivity", "str"),
                           ("exported", True, "bool")]),
    ("start", "intent-filter", []),
    ("end", "intent-filter"),
    ("end", "activity"),
    ("start", "provider", [("name", ".DataProvider", "str"),
                           ("authorities", "com.example.data", "str"),
                           ("exported", True, "bool"),
                           ("grantUriPermissions", True, "bool")]),
    ("end", "provider"),
    ("end", "application"),
    ("end", "manifest"),
]

NETWORK_CONFIG = (
    b'<network-security-config>'
    b'<base-config cleartextTrafficPermitted="true">'
    b'<trust-anchors><certificates src="user"/></trust-anchors>'
    b'</base-config></network-security-config>'
)


def titles(findings, needle):
    return [f for f in findings if needle.lower() in f["title"].lower()]


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


def main():
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        apk = Path(tmp) / "sample.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("AndroidManifest.xml", build_axml(MANIFEST))
            archive.writestr(
                "classes.dex",
                b"dex\n035\x00https://api.example.com/v1?token=abc\x00"
                b"AKIAIOSFODNN7EXAMPLE\x00")
            archive.writestr("res/xml/network_security_config.xml",
                             NETWORK_CONFIG)

        M.FINDINGS.clear()
        M._SEEN.clear()
        M.analyze_apk(str(apk))
        findings = list(M.FINDINGS)
        print(f"  APK findings: {[(f['severity'], f['title']) for f in findings]}")
        results.append(check("debuggable APK -> HIGH",
                             any(f["severity"] == "HIGH" and
                                 "debuggable" in f["title"] for f in findings)))
        results.append(check("exported provider -> HIGH",
                             any(f["severity"] == "HIGH" and
                                 "provider" in f["title"] for f in findings)))
        results.append(check("cleartext network config -> MEDIUM",
                             any(f["severity"] == "MEDIUM" and
                                 "cleartext" in f["title"] for f in findings)))
        results.append(check("user CA trust -> MEDIUM",
                             any(f["severity"] == "MEDIUM" and
                                 "user CAs" in f["title"] for f in findings)))
        results.append(check("hardcoded AWS key -> HIGH",
                             any(f["severity"] == "HIGH" and
                                 "AWS access key" in f["title"] for f in findings)))
        results.append(check("hardcoded URL inventory",
                             any("Hardcoded URL" in f["title"] for f in findings)))

        ipa = Path(tmp) / "sample.ipa"
        info = {
            "CFBundleIdentifier": "com.example.app",
            "CFBundleShortVersionString": "1.2.3",
            "get-task-allow": True,
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["example"]}],
        }
        with zipfile.ZipFile(ipa, "w") as archive:
            archive.writestr("Payload/Example.app/Info.plist",
                             plistlib.dumps(info))
            archive.writestr("Payload/Example.app/config.json",
                             b'{"api":"https://api.example.com"}')
        M.FINDINGS.clear()
        M._SEEN.clear()
        M.analyze_ipa(str(ipa))
        findings = list(M.FINDINGS)
        print(f"  IPA findings: {[(f['severity'], f['title']) for f in findings]}")
        results.append(check("iOS debug flag -> HIGH",
                             any(f["severity"] == "HIGH" and
                                 "get-task-allow" in f["title"] for f in findings)))
        results.append(check("iOS ATS arbitrary loads -> MEDIUM",
                             any(f["severity"] == "MEDIUM" and
                                 "arbitrary HTTP" in f["title"] for f in findings)))
        results.append(check("iOS bundle inventory",
                             any("iOS bundle inventory" in f["title"] for f in findings)))

    plain = (b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
             b'package="com.plain.app"><application android:debuggable="true"/>'
             b'</manifest>')
    package, permissions, application, components = M.parse_android_manifest(plain)
    results.append(check("plain XML manifest fallback",
                         package == "com.plain.app" and
                         application.get("debuggable") == "true"))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

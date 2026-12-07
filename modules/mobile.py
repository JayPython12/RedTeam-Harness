#!/usr/bin/env python3
"""
mobile.py - static Android APK / iOS IPA surface audit (offline, read-only)

No device, emulator, Frida, or external decompiler is required. The module
parses the package locally:

- Android binary `AndroidManifest.xml` (AXML) or plain XML manifest
- exported activities/services/receivers/providers and permissions
- debuggable / backup / cleartext-traffic flags
- network security config (cleartext + user CAs)
- hardcoded URLs, API keys, JWTs, and private-key headers in package files
- iOS `Info.plist` ATS/debug flags and URL schemes

It never installs, runs, or contacts the app. Findings are static evidence
only; confirm exploitability on an authorized device/lab.

Usage:
  python3 harness.py --modules mobile --mobile mobile.json

mobile.json:
{"paths": ["app.apk", "app.ipa"], "max_file_mb": 20, "max_total_mb": 200}
"""
import json
import os
import plistlib
import re
import struct
import zipfile
from pathlib import Path
from typing import List

FINDINGS = []
_SEEN = set()

TEXT_EXT = {
    ".xml", ".json", ".txt", ".properties", ".js", ".html", ".htm",
    ".css", ".yml", ".yaml", ".plist", ".strings", ".smali", ".conf",
    ".config", ".ini", ".csv", ".md",
}

SECRET_PATTERNS = [
    ("AWS access key", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("Google API key", re.compile(rb"AIza[0-9A-Za-z_\-]{35}")),
    ("Google OAuth client secret", re.compile(rb"GOCSPX-[0-9A-Za-z_\-]{20,}")),
    ("Stripe live secret", re.compile(rb"sk_live_[0-9A-Za-z]{20,}")),
    ("Slack token", re.compile(rb"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("JWT", re.compile(rb"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\."
                       rb"[A-Za-z0-9_\-]{10,}")),
    ("Private key", re.compile(
        rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,}")


def finding(severity, title, target, detail="", evidence=""):
    key = (title, target, detail)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    entry = {"module": "mobile", "severity": severity, "title": title,
             "url": target, "detail": detail,
             "evidence": str(evidence)[:400], "confidence": "candidate"}
    FINDINGS.append(entry)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title} :: {detail}", flush=True)
    return entry


def _redact(value):
    text = value.decode("latin-1", "replace") if isinstance(value, bytes) else value
    if len(text) <= 8:
        return text[:2] + "…"
    return f"{text[:4]}…{text[-2:]} (len {len(text)})"


def _scan_blob(data, origin, findings_urls):
    for label, pattern in SECRET_PATTERNS:
        match = pattern.search(data)
        if match:
            finding("HIGH", f"Hardcoded {label} in mobile package", origin,
                    f"offset {match.start()}",
                    f"{label}: {_redact(match.group(0))}")
    for match in URL_RE.finditer(data):
        url = match.group(0).decode("latin-1", "replace").rstrip("\\'\"")
        if len(url) < 12 or url in findings_urls:
            continue
        findings_urls.add(url)
        if len(findings_urls) <= 25:
            finding("INFO", "Hardcoded URL in mobile package", origin,
                    f"offset {match.start()}", url[:200])


# ── Android binary XML (AXML) ────────────────────────────────────────────

class AXML:
    def __init__(self, data):
        self.data = data
        self.strings = []

    def _string_pool(self, base):
        data = self.data
        _, header_size, size, count, style_count, flags, strings_start, \
            styles_start = struct.unpack_from("<HHIIIIII", data, base)
        if count > 100000:
            raise ValueError("string pool too large")
        offsets = struct.unpack_from(f"<{count}I", data, base + header_size)
        pool = []
        utf8 = bool(flags & 0x100)
        for offset in offsets:
            pos = base + strings_start + offset
            if utf8:
                length = data[pos]
                pos += 1
                if length & 0x80:
                    length = ((length & 0x7f) << 8) | data[pos]
                    pos += 1
                pool.append(data[pos:pos + length].decode("utf-8", "replace"))
            else:
                length = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                if length & 0x8000:
                    length = ((length & 0x7fff) << 16) | \
                        struct.unpack_from("<H", data, pos)[0]
                    pos += 2
                pool.append(data[pos:pos + 2 * length].decode(
                    "utf-16le", "replace"))
        self.strings = pool

    def _value(self, raw, dtype, data):
        if raw != 0xFFFFFFFF and raw < len(self.strings):
            return self.strings[raw]
        if dtype == 0x03 and data < len(self.strings):
            return self.strings[data]
        if dtype == 0x12:
            return "true" if data else "false"
        if dtype == 0x10:
            return str(data)
        if dtype == 0x11:
            return hex(data)
        return str(data)

    def _start(self, base):
        data = self.data
        _, header_size, size, line, comment = struct.unpack_from(
            "<HHIII", data, base)
        ns, name = struct.unpack_from("<II", data, base + 16)
        attr_start, attr_size, attr_count, _, _, _ = struct.unpack_from(
            "<HHHHHH", data, base + 24)
        attrs = {}
        for index in range(attr_count):
            offset = base + 16 + attr_start + index * attr_size
            _, attr_name, raw = struct.unpack_from("<III", data, offset)
            _, _, dtype, value = struct.unpack_from("<HBBI", data, offset + 12)
            key = self.strings[attr_name] if attr_name < len(self.strings) \
                else f"@{attr_name}"
            attrs[key] = self._value(raw, dtype, value)
        tag = self.strings[name] if name < len(self.strings) else str(name)
        return {"tag": tag, "attrs": attrs}

    def _end(self, base):
        data = self.data
        _, _, _, _, _, _, name = struct.unpack_from("<HHIIIII", data, base)
        tag = self.strings[name] if name < len(self.strings) else str(name)
        return {"end": tag}

    def parse(self):
        data = self.data
        if len(data) < 8:
            raise ValueError("AXML too short")
        elements = []
        pos = 8
        while pos + 8 <= len(data):
            ctype, header_size, size = struct.unpack_from("<HHI", data, pos)
            if size < 8:
                break
            if ctype == 0x0001:
                self._string_pool(pos)
            elif ctype == 0x0102:
                elements.append(self._start(pos))
            elif ctype == 0x0103:
                elements.append(self._end(pos))
            pos += size
        return elements


def parse_android_manifest(raw):
    """Return (package, permissions, application, components)."""
    if raw.lstrip().startswith(b"<"):
        return _parse_plain_manifest(raw)
    elements = AXML(raw).parse()

    package = ""
    permissions = []
    application = {}
    components = []
    stack = []

    for element in elements:
        if "end" in element:
            if stack:
                stack.pop()
            continue
        tag = element.get("tag", "")
        attrs = element.get("attrs") or {}
        if tag == "manifest":
            package = attrs.get("package", package)
        elif tag == "uses-permission":
            name = attrs.get("name")
            if name:
                permissions.append(name)
        elif tag == "application":
            application = attrs
        elif tag in ("activity", "activity-alias", "service", "receiver",
                     "provider"):
            component = {"tag": tag, "attrs": attrs, "intent_filter": False}
            components.append(component)
            stack.append(component)
            continue
        elif tag == "intent-filter":
            for frame in reversed(stack):
                if isinstance(frame, dict):
                    frame["intent_filter"] = True
                    break
        stack.append(tag)
    return package, permissions, application, components


def _parse_plain_manifest(raw):
    import xml.etree.ElementTree as ET
    root = ET.fromstring(raw)
    android = "{http://schemas.android.com/apk/res/android}"
    package = root.get("package", "")
    permissions = []
    application = {}
    components = []
    for child in root:
        tag = child.tag.split("}")[-1]
        if tag == "uses-permission":
            name = child.get(android + "name")
            if name:
                permissions.append(name)
        elif tag == "application":
            application = {key.split("}")[-1]: value
                           for key, value in child.attrib.items()}
            for node in child:
                node_tag = node.tag.split("}")[-1]
                if node_tag in ("activity", "activity-alias", "service",
                                "receiver", "provider"):
                    attrs = {key.split("}")[-1]: value
                             for key, value in node.attrib.items()}
                    components.append({
                        "tag": node_tag, "attrs": attrs,
                        "intent_filter": any(
                            sub.tag.split("}")[-1] == "intent-filter"
                            for sub in node)})
    return package, permissions, application, components


def _audit_manifest(package, permissions, application, components, origin):
    if application.get("debuggable") == "true":
        finding("HIGH", "Android app is debuggable", origin,
                f"package={package}",
                "android:debuggable=true exposes the app to runtime debugging "
                "and data extraction.")
    if application.get("allowBackup", "true") != "false":
        finding("LOW", "Android backup is enabled", origin,
                f"package={package}", "android:allowBackup is not false.")
    if application.get("usesCleartextTraffic") == "true":
        finding("LOW", "Android app permits cleartext traffic", origin,
                f"package={package}",
                "android:usesCleartextTraffic=true allows HTTP.")

    for component in components:
        attrs = component["attrs"]
        tag = component["tag"]
        name = attrs.get("name", "(unnamed)")
        exported_attr = attrs.get("exported")
        if exported_attr is not None:
            exported = exported_attr == "true"
        elif tag == "provider":
            exported = True
        else:
            exported = component["intent_filter"]
        permission = attrs.get("permission")
        if not exported or permission:
            continue
        if tag == "provider":
            finding("HIGH", "Exported Android content provider without permission",
                    origin, f"package={package} provider={name}",
                    "Any app on the device can query this provider unless it "
                    "enforces its own caller checks.")
        elif tag == "activity-alias":
            finding("MEDIUM", "Exported Android activity alias without permission",
                    origin, f"package={package} alias={name}")
        else:
            finding("MEDIUM", f"Exported Android {tag} without permission",
                    origin, f"package={package} {tag}={name}",
                    "Exported without android:permission; confirm the intent "
                    "handler does not expose sensitive actions.")
        if tag == "provider" and attrs.get("grantUriPermissions") == "true":
            finding("HIGH", "Android provider grants URI permissions",
                    origin, f"package={package} provider={name}",
                    "android:grantUriPermissions=true widens access to provider "
                    "URIs.")


def _audit_network_config(files, origin):
    for name, data in files:
        lowered = data.lower()
        if re.search(rb"cleartexttrafficpermitted\s*=\s*[\"']true", lowered):
            finding("MEDIUM", "Android network security config permits cleartext",
                    origin, name,
                    "A network security config allows cleartext traffic.")
        if re.search(rb"<certificates[^>]*src\s*=\s*[\"']user", lowered):
            finding("MEDIUM", "Android network security config trusts user CAs",
                    origin, name,
                    "User-installed CAs enable interception on rooted or "
                    "managed devices.")


# ── Package readers ──────────────────────────────────────────────────────

def _read_package(path, max_file_mb, max_total_mb):
    files = []
    total = 0
    per_file = max_file_mb * 1024 * 1024
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir() or info.file_size > per_file:
                continue
            if total + info.file_size > max_total_mb * 1024 * 1024:
                break
            try:
                data = archive.read(info)
            except (RuntimeError, OSError):
                continue
            total += len(data)
            files.append((info.filename, data))
    return files


def analyze_apk(path, max_file_mb=20, max_total_mb=200):
    origin = str(path)
    try:
        files = _read_package(path, max_file_mb, max_total_mb)
    except (zipfile.BadZipFile, OSError) as exc:
        finding("INFO", "APK could not be read", origin, str(exc))
        return
    manifest = next((data for name, data in files
                     if name == "AndroidManifest.xml"), None)
    if manifest is None:
        finding("INFO", "APK has no AndroidManifest.xml", origin)
        return
    try:
        package, permissions, application, components = \
            parse_android_manifest(manifest)
    except Exception as exc:  # noqa: BLE001
        finding("INFO", "AndroidManifest.xml could not be parsed", origin,
                f"{type(exc).__name__}: {exc}")
        return
    finding("INFO", "Android package inventory", origin,
            f"package={package} permissions={len(permissions)} "
            f"components={len(components)}")
    _audit_manifest(package, permissions, application, components, origin)

    urls = set()
    xml_blobs = []
    for name, data in files:
        suffix = Path(name).suffix.lower()
        if suffix == ".dex" or suffix in TEXT_EXT:
            _scan_blob(data, f"{origin}!/{name}", urls)
        if name.startswith("res/xml/") and suffix == ".xml":
            xml_blobs.append((name, data))
    _audit_network_config(xml_blobs, origin)

    debug_strings = (b"magisk", b"frida", b"xposed", b"supersu")
    for name, data in files:
        lowered = data.lower()
        for marker in debug_strings:
            if marker in lowered:
                finding("INFO", "Android root/instrumentation indicator",
                        origin, f"{name}: {marker.decode()}")
                break


def analyze_ipa(path, max_file_mb=20, max_total_mb=200):
    origin = str(path)
    try:
        files = _read_package(path, max_file_mb, max_total_mb)
    except (zipfile.BadZipFile, OSError) as exc:
        finding("INFO", "IPA could not be read", origin, str(exc))
        return
    plist = next((data for name, data in files
                  if name.startswith("Payload/") and
                  name.endswith(".app/Info.plist")), None)
    if plist is None:
        finding("INFO", "IPA has no app Info.plist", origin)
        return
    try:
        info = plistlib.loads(plist)
    except Exception as exc:  # noqa: BLE001
        finding("INFO", "IPA Info.plist could not be parsed", origin,
                f"{type(exc).__name__}: {exc}")
        return
    bundle = info.get("CFBundleIdentifier", "")
    version = info.get("CFBundleShortVersionString", "")
    finding("INFO", "iOS bundle inventory", origin,
            f"bundle={bundle} version={version}")
    if info.get("get-task-allow") is True:
        finding("HIGH", "iOS app allows debugging (get-task-allow)", origin,
                f"bundle={bundle}", "get-task-allow=true enables debuggers.")
    ats = info.get("NSAppTransportSecurity") or {}
    if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
        finding("MEDIUM", "iOS app allows arbitrary HTTP loads", origin,
                f"bundle={bundle}", "NSAllowsArbitraryLoads=true disables ATS.")
    if info.get("UIFileSharingEnabled") is True:
        finding("LOW", "iOS app exposes documents via file sharing", origin,
                f"bundle={bundle}")
    schemes = []
    for entry in info.get("CFBundleURLTypes") or []:
        if isinstance(entry, dict):
            schemes.extend(entry.get("CFBundleURLSchemes") or [])
    if schemes:
        finding("INFO", "iOS URL schemes", origin, ", ".join(schemes[:10]))

    urls = set()
    for name, data in files:
        suffix = Path(name).suffix.lower()
        if suffix in TEXT_EXT or suffix in (".dylib", ".a"):
            _scan_blob(data, f"{origin}!/{name}", urls)


def run(targets: List[str], mobile=None, module_timeout: int = 120):
    config = {}
    if isinstance(mobile, str) and mobile:
        try:
            with open(mobile) as fh:
                config = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] mobile: cannot read config: {exc}", flush=True)
            return []
    elif isinstance(mobile, dict):
        config = mobile

    paths = list(config.get("paths") or [])
    for target in targets:
        path = Path(str(target))
        if path.exists():
            paths.append(str(path))
    expanded = []
    for item in paths:
        path = Path(item)
        if path.is_dir():
            expanded.extend(str(p) for p in path.rglob("*.apk"))
            expanded.extend(str(p) for p in path.rglob("*.ipa"))
        else:
            expanded.append(str(path))
    if not expanded:
        print("[SKIP] mobile: no .apk/.ipa path supplied (use --mobile)", flush=True)
        return []

    max_file_mb = float(config.get("max_file_mb") or 20)
    max_total_mb = float(config.get("max_total_mb") or 200)
    for path in expanded:
        if not os.path.isfile(path):
            print(f"   [!] mobile: not a file: {path}", flush=True)
            continue
        suffix = Path(path).suffix.lower()
        if suffix == ".apk":
            analyze_apk(path, max_file_mb, max_total_mb)
        elif suffix == ".ipa":
            analyze_ipa(path, max_file_mb, max_total_mb)
        else:
            print(f"   [!] mobile: unsupported package: {path}", flush=True)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(json.dumps(run(sys.argv[1:]), indent=2))

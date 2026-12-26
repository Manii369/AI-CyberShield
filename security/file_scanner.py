"""Static file analysis. Files are inspected in memory and are never saved, opened or run."""

import hashlib
import io
import math
import re
import struct
import zipfile
from collections import Counter
from datetime import datetime, timezone

from security.reputation import virustotal_file
from security.results import ScanResult
from security.url_features import InvalidUrl, parse_url

MAX_FILE_SIZE = 10 * 1024 * 1024
MAX_MEMBER = 5 * 1024 * 1024
MAX_UNPACKED = 25 * 1024 * 1024
# Kept in two pieces so that antivirus software does not flag this source file.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

SIGNATURES = (
    (b"\x7fELF", "Linux executable"), (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image"), (b"GIF89a", "GIF image"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Legacy Office document"),
    (b"Rar!\x1a\x07", "RAR archive"), (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b", "Gzip archive"), (b"\xcf\xfa\xed\xfe", "macOS executable"),
    (b"\xca\xfe\xba\xbe", "macOS executable or Java class"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut"), (b"{\\rtf", "RTF document"),
)
EXPECTED = {
    "pdf": {"PDF document"}, "png": {"PNG image"}, "jpg": {"JPEG image"}, "jpeg": {"JPEG image"},
    "gif": {"GIF image"}, "exe": {"Windows executable"}, "dll": {"Windows executable"},
    "docx": {"Office document"}, "xlsx": {"Office document"}, "pptx": {"Office document"},
    "docm": {"Office document"}, "xlsm": {"Office document"}, "doc": {"Legacy Office document"},
    "xls": {"Legacy Office document"}, "ppt": {"Legacy Office document"}, "zip": {"ZIP archive"},
    "txt": {"Text"}, "csv": {"Text"}, "json": {"Text"}, "md": {"Text"},
}
EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta",
    "msi", "jar", "lnk", "dll", "cpl", "iso", "img",
}
DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "zip", "mp4"}
SUSPICIOUS_IMPORTS = {
    b"CreateRemoteThread": "inject code into another program",
    b"WriteProcessMemory": "write into another program's memory",
    b"VirtualAllocEx": "reserve memory in another program",
    b"SetWindowsHookEx": "intercept keyboard or mouse input",
    b"GetAsyncKeyState": "read key presses",
    b"URLDownloadToFile": "download files",
    b"CryptEncrypt": "encrypt data",
    b"IsDebuggerPresent": "detect analysis tools",
}
SCRIPT_PATTERNS = (
    ("high", "Encoded PowerShell command",
     re.compile(rb"powershell[^\r\n]{0,120}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", re.I)),
    ("high", "Downloads and runs code",
     re.compile(rb"(?:iex|invoke-expression)[^\r\n]{0,120}(?:downloadstring|invoke-webrequest|iwr\b)"
                rb"|(?:downloadstring|invoke-webrequest)[^\r\n]{0,160}\|\s*iex", re.I)),
    ("high", "Downloads and runs code",
     re.compile(rb"(?:curl|wget)\s[^\r\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", re.I)),
    ("high", "Reverse shell command",
     re.compile(rb"(?:/dev/tcp/\d|\bnc(?:at)?\s[^\r\n]{0,60}-e\s+/bin/|bash\s+-i\s+>&)", re.I)),
    ("medium", "Decodes hidden code and runs it",
     re.compile(rb"(?:eval|exec)\s*\(\s*(?:atob|unescape|base64_decode|gzinflate|"
                rb"(?:base64\.)?b64decode|String\.fromCharCode|__import__)", re.I)),
    ("medium", "Uses Windows scripting to start programs",
     re.compile(rb"WScript\.Shell|Shell\.Application|ShellExecute", re.I)),
    ("high", "Deletes Windows backups",
     re.compile(rb"vssadmin[^\r\n]{0,40}delete\s+shadows|wbadmin\s+delete", re.I)),
)
AUTORUN = re.compile(rb"Auto_?Open|Document_?Open|Workbook_?Open|AutoExec", re.I)


def entropy(data):
    if not data:
        return 0.0
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in Counter(data).values())


def entropy_profile(data, blocks=64):
    """Entropy of consecutive slices, for display."""
    if len(data) < 256:
        return []
    size = max(64, math.ceil(len(data) / blocks))
    slices = [data[i:i + size] for i in range(0, len(data), size)]
    return [round(entropy(part), 2) for part in slices if len(part) >= 32]


def detect_type(data):
    if data[:2] == b"MZ" and len(data) > 64:
        offset = struct.unpack_from("<I", data, 60)[0]
        if data[offset:offset + 4] == b"PE\0\0":
            return "Windows executable"
    for signature, name in SIGNATURES:
        if data.startswith(signature):
            return name
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        try:
            names = set(zipfile.ZipFile(io.BytesIO(data)).namelist())
        except (zipfile.BadZipFile, ValueError, NotImplementedError):
            return "Damaged ZIP archive"
        if "[Content_Types].xml" in names:
            return "Office document"
        if "META-INF/MANIFEST.MF" in names:
            return "Java or Android package"
        return "ZIP archive"
    sample = data[:8192]
    if sample.startswith(b"#!"):
        return "Script"
    if b"\0" not in sample:
        control = sum(byte < 9 or 13 < byte < 32 for byte in sample)
        if control <= len(sample) * 0.02:
            return "Text"
    return "Unknown binary data"


def clean_name(name):
    name = re.split(r"[\\/]", name or "")[-1]
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", name)[:120] or "unnamed file"


def check_name(result, raw_name, name, file_type):
    parts = name.lower().rsplit(".", 2)
    extension = parts[-1] if len(parts) > 1 else ""
    if re.search(r"[\u202a-\u202e\u2066-\u2069]", raw_name or ""):
        result.find("high", "File name hides its real ending",
                    "It contains invisible characters that reverse the displayed text.", "File name")
    if len(parts) == 3 and parts[1] in DOCUMENT_EXTENSIONS and extension in EXECUTABLE_EXTENSIONS:
        result.find("high", "Double file extension",
                    f"It looks like a .{parts[1]} file but is really a .{extension} file.", "File name")
    expected = EXPECTED.get(extension)
    if expected and file_type not in expected:
        harmful = file_type in {"Windows executable", "Linux executable", "Windows shortcut"}
        result.find("high" if harmful else "medium", "Content does not match the file name",
                    f"The name ends in .{extension}, but the content is: {file_type.lower()}.",
                    "File type")


def check_pe(result, data):
    try:
        pe = struct.unpack_from("<I", data, 60)[0]
        machine, count, stamp = struct.unpack_from("<HHI", data, pe + 4)
        optional_size = struct.unpack_from("<H", data, pe + 20)[0]
        optional = pe + 24
        magic = struct.unpack_from("<H", data, optional)[0]
        directories = optional + (112 if magic == 0x20B else 96)
        security_size = struct.unpack_from("<I", data, directories + 4 * 8 + 4)[0]
        sections, table = [], optional + optional_size
        for index in range(min(count, 40)):
            offset = table + index * 40
            name = data[offset:offset + 8].rstrip(b"\0").decode("ascii", "replace")
            size, pointer = struct.unpack_from("<II", data, offset + 16)
            flags = struct.unpack_from("<I", data, offset + 36)[0]
            body = data[pointer:pointer + size]
            sections.append({"name": name or "(none)", "size": size,
                             "entropy": round(entropy(body), 2), "flags": flags})
    except struct.error:
        result.find("medium", "Damaged program header",
                    "The Windows program header could not be read completely.", "Program analysis")
        result.check("Program analysis", "failed", "Header is damaged")
        return
    result.extra["sections"] = [{k: s[k] for k in ("name", "size", "entropy")} for s in sections]
    result.facts["Processor"] = {0x14C: "32-bit x86", 0x8664: "64-bit x86", 0xAA64: "ARM64"}.get(
        machine, f"0x{machine:x}")
    try:
        result.facts["Build time in header"] = datetime.fromtimestamp(stamp, timezone.utc).strftime(
            "%Y-%m-%d (can be forged)")
    except (ValueError, OSError):
        pass
    result.facts["Digital signature"] = "Present, not verified" if security_size else "None"
    packed = [s["name"] for s in sections if s["entropy"] > 7.2 and s["size"] > 1024]
    if packed or any(s["name"].upper().startswith("UPX") for s in sections):
        result.find("medium", "Program appears packed or encrypted",
                    f"Sections with hidden content: {', '.join(packed) or 'UPX'}. Installers do "
                    "this too.", "Program analysis")
    if any(s["flags"] & 0x20000000 and s["flags"] & 0x80000000 for s in sections):
        result.find("medium", "Program can rewrite its own code",
                    "A section is both writable and executable.", "Program analysis")
    calls = {name: use for name, use in SUSPICIOUS_IMPORTS.items() if name in data}
    if calls:
        names = ", ".join(name.decode() for name in calls)
        injection = {b"CreateRemoteThread", b"WriteProcessMemory"} <= calls.keys()
        result.find("high" if injection else "low", "Refers to sensitive Windows functions",
                    f"It can {'; '.join(dict.fromkeys(calls.values()))} ({names}).",
                    "Program analysis")
    result.check("Program analysis", "done", f"{len(sections)} sections read")


def check_pdf(result, data):
    normal = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), data)
    script = bool(re.search(rb"/(?:JavaScript|JS)\b", normal))
    automatic = bool(re.search(rb"/(?:OpenAction|AA)\b", normal))
    if re.search(rb"/Launch\b", normal):
        result.find("high", "PDF can start a program", "It contains a Launch action.", "PDF analysis")
    if script:
        result.find("high" if automatic else "medium", "PDF contains JavaScript",
                    "It runs as soon as the file is opened." if automatic
                    else "Scripts are rare in ordinary documents.", "PDF analysis")
    if re.search(rb"/EmbeddedFile\b", normal):
        result.find("low", "PDF carries another file inside", "Check the attachment separately.",
                    "PDF analysis")
    note = "Compressed objects were not unpacked" if b"/ObjStm" in normal else "Active content checked"
    result.check("PDF analysis", "done", note)


def check_archive(result, data, office):
    source = "Office analysis" if office else "Archive analysis"
    contents = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        members = archive.infolist()
        unpacked = sum(member.file_size for member in members)
        encrypted = any(member.flag_bits & 1 for member in members)
        result.facts["Files inside"] = len(members)
        if unpacked > 100 * max(len(data), 1) and unpacked > 100 * 1024 * 1024:
            result.find("high", "Possible decompression bomb",
                        f"It would unpack to {unpacked // (1024 * 1024):,} MB.", source)
        names = [member.filename for member in members]
        if any(name.startswith("/") or ".." in re.split(r"[\\/]", name) for name in names):
            result.find("high", "Archive tries to write outside its folder",
                        "A member path points to a parent folder.", source)
        if encrypted:
            result.find("medium", "Contents are encrypted",
                        "Password-protected archives are used to avoid scanning.", source)
        if not office:
            programs = [n for n in names if n.lower().rsplit(".", 1)[-1] in EXECUTABLE_EXTENSIONS]
            if programs:
                result.find("medium", "Archive contains programs or scripts",
                            ", ".join(clean_name(n) for n in programs[:5]), source)
        budget = MAX_UNPACKED
        for member in members[:300]:
            if member.flag_bits & 1 or member.is_dir() or member.file_size > MAX_MEMBER:
                continue
            if member.file_size > budget:
                break
            with archive.open(member) as handle:
                body = handle.read(MAX_MEMBER)
            budget -= len(body)
            contents.append((member.filename, body))
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, ValueError, OSError,
            RuntimeError, EOFError) + _codec_errors():
        result.find("low", "Archive is damaged", "Some contents could not be read.", source)
        result.check(source, "failed", "Archive could not be read completely")
        return contents
    if office:
        macros = [body for name, body in contents if name.lower().endswith("vbaproject.bin")]
        if any(name.lower().endswith("vbaproject.bin") for name in names):
            automatic = any(AUTORUN.search(body) for body in macros)
            result.find("high" if automatic else "medium", "Document contains macros",
                        "A macro is set to run when the document opens." if automatic
                        else "Macros are programs. Do not enable them unless you expect them.", source)
        for name, body in contents:
            if name.endswith(".rels") and re.search(
                rb'(?:attachedTemplate|oleObject|frame)"[^>]*TargetMode="External"'
                rb'|TargetMode="External"[^>]*(?:attachedTemplate|oleObject)', body
            ):
                result.find("high", "Document loads remote content when opened",
                            "It points to an external template or object.", source)
                break
        if any(re.search(rb"\bDDE(?:AUTO)?\b\s", body) for name, body in contents
               if name.endswith("document.xml")):
            result.find("high", "Document can start commands through DDE",
                        "A DDE field was found in the text.", source)
    result.check(source, "done", f"{len(contents)} of {len(members)} files inspected")
    return contents


def _codec_errors():
    import lzma
    import zlib

    return (zlib.error, lzma.LZMAError)


def check_strings(result, data, label=""):
    seen = {item["title"] for item in result.findings}
    for severity, title, pattern in SCRIPT_PATTERNS:
        match = pattern.search(data)
        if match and title not in seen:
            seen.add(title)
            snippet = re.sub(r"[^\x20-\x7e]", " ", match.group(0).decode("latin-1"))[:120]
            result.find(severity, title, f"Found{label}: {snippet}", "Content patterns")


def extract_links(blobs):
    links = {}
    for blob in blobs:
        for raw in re.findall(rb"https?://[^\s\"'<>()\x00-\x1f\x7f-\xff\\]{4,300}", blob):
            text = raw.decode("ascii").rstrip(".,;")
            try:
                parsed = parse_url(text)
            except InvalidUrl:
                continue
            if parsed.host in {"schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org",
                               "purl.org", "ns.adobe.com"}:
                continue
            links.setdefault(parsed.url, parsed)
            if len(links) >= 200:
                return list(links.values())
    return list(links.values())


def scan_file(raw_name, data, model, feeds, vt_key=None):
    name = clean_name(raw_name)
    result = ScanResult(kind="file", target=name)
    digest = hashlib.sha256(data).hexdigest()
    file_type = detect_type(data)
    overall = entropy(data)
    result.facts.update({
        "Detected type": file_type, "Size": f"{len(data):,} bytes", "SHA-256": digest,
        "SHA-1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "MD5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "Entropy": f"{overall:.2f} of 8 bits per byte",
    })
    result.extra["entropy"] = entropy_profile(data)
    check_name(result, raw_name, name, file_type)
    result.check("File type and name", "done", file_type)

    test_file = EICAR in data
    blobs = [data]
    if file_type == "Windows executable":
        check_pe(result, data)
    elif file_type == "PDF document":
        check_pdf(result, data)
    elif file_type in {"Office document", "ZIP archive", "Java or Android package"}:
        contents = check_archive(result, data, office=file_type == "Office document")
        for member, body in contents:
            test_file |= EICAR in body
            check_strings(result, body, f" in {clean_name(member)}")
        blobs = [body for _, body in contents]
    elif file_type == "Legacy Office document":
        if re.search(rb"V\0B\0A\0|_VBA_PROJECT|\0A\0t\0t\0r\0i\0b", data):
            result.find("high" if AUTORUN.search(data) else "medium", "Document contains macros",
                        "Macros are programs. Do not enable them unless you expect them.",
                        "Office analysis")
        result.check("Office analysis", "done", "Checked for macros")
    elif file_type == "Windows shortcut":
        result.find("medium", "Windows shortcut", "Shortcuts can run commands and are often used "
                    "in malware emails.", "File type")
    check_strings(result, data)
    result.check("Content patterns", "done", f"{len(SCRIPT_PATTERNS)} patterns")
    if test_file:
        result.find("critical", "EICAR antivirus test file",
                    "This is a harmless file that every scanner must detect. It proves detection "
                    "works; it is not real malware.", "Signature")

    links = extract_links(blobs)
    if links:
        scored = []
        for parsed in links[:50]:
            listed = feeds.match_url(parsed)
            prediction = model.predict(parsed)
            scored.append({"url": parsed.url[:200], "probability": prediction.get("probability"),
                           "listed": listed == "url"})
        scored.sort(key=lambda item: (-item["listed"], -(item["probability"] or 0)))
        result.extra["links"] = scored[:12]
        result.facts["Links inside"] = len(links)
        if any(item["listed"] for item in scored):
            result.find("critical", "Contains a known phishing link",
                        next(i["url"] for i in scored if i["listed"]), "OpenPhish")
    result.check("Embedded links", "done", f"{len(links)} found")

    engines = virustotal_file(digest, vt_key, result)
    decide(result, test_file, engines)
    return result


def decide(result, test_file, engines):
    high = sum(item["severity"] in {"critical", "high"} for item in result.findings)
    medium = sum(item["severity"] == "medium" for item in result.findings)
    result.score = min(100, high * 40 + medium * 15
                       + 4 * sum(i["severity"] == "low" for i in result.findings))
    if test_file:
        result.verdict, result.score = "malicious", 100
        result.summary = "Test signature detected. This is the harmless EICAR file, not real malware."
    elif engines >= 5 or result.has("critical"):
        result.verdict, result.score = "malicious", max(result.score, 90)
        result.summary = "There is direct evidence that this file is harmful. Do not open it."
    elif high >= 2:
        result.verdict, result.score = "malicious", max(result.score, 85)
        result.summary = "Several strong signs of malware were found. Do not open it."
    elif high or engines or medium >= 2:
        result.verdict, result.score = "suspicious", min(max(result.score, 60), 84)
        result.summary = "This file has features that malware often uses. Confirm the source first."
    elif medium:
        result.verdict, result.score = "caution", min(max(result.score, 35), 59)
        result.summary = "One feature needs a closer look before you open this file."
    else:
        result.verdict = "clear"
        result.summary = ("No threats were found by static checks. New malware can still look "
                          "normal to static analysis.")

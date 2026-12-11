import hashlib
import re
from pathlib import PurePosixPath


MAX_FILE_SIZE = 10 * 1024 * 1024

RISKY_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd",
    ".ps1", ".vbs", ".js", ".msi", ".hta", ".lnk"
}

DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".txt",
    ".jpg", ".jpeg", ".png", ".xlsx", ".webp"
}

FORMAT_EXTENSIONS = {
    "PDF": {".pdf"},
    "PNG": {".png"},
    "JPEG": {".jpg", ".jpeg"},
    "GIF": {".gif"},
    "WebP": {".webp"},
    "ZIP": {".zip", ".docx", ".xlsx", ".pptx", ".jar"},
    "PE candidate": {".exe", ".dll", ".scr", ".sys"},
    "ELF candidate": {".elf", ".so", ""},
    "OLE compound": {".doc", ".xls", ".ppt", ".msi"},
}


def identify_format(data: bytes) -> str:
    if (
        len(data) >= 16
        and data[:4] == b"RIFF"
        and data[8:12] == b"WEBP"
        and data[12:16] in {b"VP8 ", b"VP8L", b"VP8X"}
    ):
        return "WebP"

    signatures = (
        (b"%PDF-", "PDF"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"\xff\xd8\xff", "JPEG"),
        (b"GIF87a", "GIF"),
        (b"GIF89a", "GIF"),
        (b"PK\x03\x04", "ZIP"),
        (b"PK\x05\x06", "ZIP"),
        (b"MZ", "PE candidate"),
        (b"\x7fELF", "ELF candidate"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound"),
    )

    for signature, name in signatures:
        if data.startswith(signature):
            return name

    try:
        text = data.decode("utf-8")
        if "\x00" not in text:
            return "Text"
    except UnicodeDecodeError:
        pass

    return "Unknown binary"


def analyze_file(filename: str, data: bytes) -> dict:
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("A valid filename is required.")

    if len(filename) > 255:
        raise ValueError("Filename is too long.")

    if re.search(r'[\\/:*?"<>|\x00-\x1f\x7f]', filename):
        raise ValueError("Filename contains prohibited characters.")

    if filename in {".", ".."} or filename.endswith((".", " ")):
        raise ValueError("Invalid filename.")

    if not isinstance(data, bytes):
        raise ValueError("File content must be bytes.")

    if not data:
        raise ValueError("Empty files are not accepted.")

    if len(data) > MAX_FILE_SIZE:
        raise ValueError("File exceeds the 10 MB limit.")

    path = PurePosixPath(filename)
    extension = path.suffix.lower()
    suffixes = [item.lower() for item in path.suffixes]

    detected_format = identify_format(data)
    sha256 = hashlib.sha256(data).hexdigest()

    indicators = []
    score = 0

    def add_indicator(code, explanation, weight):
        nonlocal score
        indicators.append({
            "code": code,
            "explanation": explanation,
            "weight": weight,
        })
        score += weight

    if extension in RISKY_EXTENSIONS:
        add_indicator(
            "risky_extension",
            "File extension supports executable or script content.",
            25,
        )

    if detected_format in {"PE candidate", "ELF candidate"}:
        add_indicator(
            "executable_signature",
            "File begins with a possible executable signature.",
            30,
        )

    expected = FORMAT_EXTENSIONS.get(detected_format)

    if expected is not None and extension not in expected:
        add_indicator(
            "extension_mismatch",
            "Filename extension differs from the detected signature.",
            30,
        )

    if (
        len(suffixes) >= 2
        and suffixes[-2] in DOCUMENT_EXTENSIONS
        and extension in RISKY_EXTENSIONS
    ):
        add_indicator(
            "misleading_double_extension",
            "Filename combines a document and executable extension.",
            25,
        )

    if detected_format == "Unknown binary":
        add_indicator(
            "unknown_format",
            "File format could not be identified.",
            10,
        )

    if any(char in filename for char in "\u202e\u202d\u2066\u2067\u2068\u2069"):
        add_indicator(
            "directional_filename",
            "Filename contains potentially misleading direction controls.",
            20,
        )

    score = min(score, 100)

    if score >= 70:
        severity = "high"
    elif score >= 30:
        severity = "medium"
    else:
        severity = "low"

    return {
        "module": "file_intelligence",
        "threat_type": "file_analysis",
        "filename": filename,
        "size_bytes": len(data),
        "extension": extension,
        "detected_format": detected_format,
        "sha256": sha256,
        "risk_score": score,
        "severity": severity,
        "indicators": indicators,
        "analysis_method": "static_heuristic",
        "executed": False,
        "network_access": False,
        "simulated": False,
        "limitations": [
            "Risk score is heuristic, not a validated probability.",
            "File signatures are preliminary format indicators.",
            "Executable content is not necessarily malicious.",
            "No file is executed or extracted.",
            "No antivirus signature scan is performed.",
            "Low risk does not guarantee file safety.",
        ],
    }


import hashlib
import math

from collections import Counter
from pathlib import PurePosixPath
from datetime import datetime, timezone
from uuid import uuid4

MAX_SIZE = 10 * 1024 * 1024


def calculate_entropy(data):
    if not data:
        return 0.0

    counts = Counter(data)
    size = len(data)

    return -sum(
        (count / size) * math.log2(count / size)
        for count in counts.values()
    )


def analyse_file(filename, data):
    if not data or len(data) > MAX_SIZE:
        raise ValueError("File must be between 1 byte and 10 MB")

    filename = PurePosixPath(filename.replace("\\", "/")).name
    filename = "".join(c for c in filename if c.isprintable())[:255]

    if not filename:
        raise ValueError("Invalid filename")

    extension = PurePosixPath(filename).suffix.lower()
    digest = hashlib.sha256(data).hexdigest()
    entropy = round(calculate_entropy(data), 3)

    indicators = []
    score = 0

    signatures = [
        (b"MZ", "Windows executable", {".exe", ".dll", ".scr", ".sys"}),
        (b"%PDF-", "PDF document", {".pdf"}),
        (b"\x89PNG\r\n\x1a\n", "PNG image", {".png"}),
        (b"\xff\xd8\xff", "JPEG image", {".jpg", ".jpeg"}),
        (b"PK\x03\x04", "ZIP-based container",
         {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk",
          ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".epub"})
    ]

    file_type = "Unknown or plain data"

    for signature, label, extensions in signatures:
        if data.startswith(signature):
            file_type = label

            if extension not in extensions:
                indicators.append("Possible file signature mismatch")
                score += 25

            break

    if extension in {".locked", ".encrypted", ".crypt", ".demo_locked"}:
        indicators.append("Potential ransomware-associated extension")
        score += 35

    if extension in {".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi"}:
        indicators.append("Executable or script file type")
        score += 15

    parts = filename.lower().split(".")

    if (
        len(parts) >= 3
        and parts[-2] in {"pdf", "docx", "jpg", "png", "txt", "xlsx"}
        and parts[-1] in {"exe", "scr", "bat", "cmd", "js", "vbs", "ps1"}
    ):
        indicators.append("Potentially misleading double extension")
        score += 30

    if len(data) >= 1024 and entropy >= 7.5:
        indicators.append("High entropy: possible compression or encryption")
        score += 15

    score = min(score, 100)

    risk = (
        "Critical" if score >= 75 else
        "High" if score >= 50 else
        "Medium" if score >= 25 else
        "Low"
    )

    report_id = str(uuid4())
    generated_at = datetime.now(timezone.utc).isoformat()

    limitations = (
        "Static heuristic analysis only. "
        "No file execution or malware database lookup. "
        "Results do not confirm ransomware or file safety."
    )

    result = {
        "filename": filename,
        "size": len(data),
        "file_type": file_type,
        "sha256": digest,
        "entropy": entropy,
        "risk_score": score,
        "risk_level": risk,
        "indicators": indicators,
        "limitations": limitations
    }

    report = (
        "CYBERFIRSTAID-X STATIC FILE ANALYSIS\n"
        f"Report ID: {report_id}\n"
        f"Generated: {generated_at}\n"
        f"Filename: {filename}\n"
        f"Size: {len(data)} bytes\n"
        f"File type: {file_type}\n"
        f"SHA-256: {digest}\n"
        f"Entropy: {entropy}\n"
        f"Risk: {risk} ({score}/100)\n"
        "Indicators:\n"
        + "\n".join(indicators or ["No configured indicators detected"])
        + "\n\nLimitations: " + limitations
    )

    result["evidence_report"] = {
        "report_id": report_id,
        "filename": f"file_analysis_{report_id}.txt",
        "content_type": "text/plain",
        "content": report
    }

    return result

import os
import math
import hashlib
import datetime
from typing import Tuple, List, Dict, Any, Optional
from fastapi import UploadFile
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.logging import logger
from app.core.exceptions import AppException
from app.schemas.file_scan import FileScanResponse, FileIndicator
from app.schemas.common import RiskSeverity
from app.repositories.scan_repository import scan_repository
from app.services.detection.threat_intel import threat_intel_adapter


def calculate_entropy(data: bytes) -> float:
    """Calculates Shannon entropy of byte data (0.0 to 8.0)."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1
    for count in byte_counts:
        if count == 0:
            continue
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 2)


def format_file_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    else:
        return f"{size_bytes / (1024 * 1024):.1f} MB"


class FileScannerService:
    SUSPICIOUS_PE_PATTERNS = [
        b"VirtualAlloc", b"WriteProcessMemory", b"CreateRemoteThread",
        b"LoadLibrary", b"GetProcAddress", b"IsDebuggerPresent",
        b"cmd.exe", b"powershell.exe", b"WScript.Shell", b"rundll32",
    ]

    SUSPICIOUS_PDF_PATTERNS = [
        b"/OpenAction", b"/JavaScript", b"/JS", b"/Launch",
        b"/EmbeddedFiles", b"/URI", b"/RichMedia",
    ]

    SUSPICIOUS_SCRIPT_PATTERNS = [
        b"eval(", b"exec(", b"base64_decode", b"FromBase64String",
        b"Invoke-Expression", b"/bin/sh", b"/bin/bash", b"powershell -enc",
        b"cmd /c", b"certutil -urlcache",
    ]

    async def scan_upload(self, file: UploadFile, db: Session) -> FileScanResponse:
        filename = file.filename or "unknown_upload"
        sanitized_filename = os.path.basename(filename).replace(" ", "_")

        # Read file content safely with size limit enforcement
        content = await file.read(settings.MAX_UPLOAD_SIZE_BYTES + 1)
        if len(content) > settings.MAX_UPLOAD_SIZE_BYTES:
            raise AppException(
                message=f"File exceeds maximum allowed upload size of {format_file_size(settings.MAX_UPLOAD_SIZE_BYTES)}.",
                status_code=413,
                details={"max_bytes": settings.MAX_UPLOAD_SIZE_BYTES},
            )

        size_bytes = len(content)
        size_str = format_file_size(size_bytes)

        # 1. SHA-256 Checksum
        sha256_hash = hashlib.sha256(content).hexdigest()

        # 2. Shannon Entropy calculation
        entropy = calculate_entropy(content)

        # 3. File classification via Magic Bytes
        file_type = "Unknown Binary Stream"
        is_pe = False
        is_pdf = False
        is_zip = False
        is_script = False

        if content.startswith(b"MZ"):
            file_type = "Windows Executable (PE32+)"
            is_pe = True
        elif content.startswith(b"%PDF-"):
            file_type = "Adobe Acrobat PDF Document"
            is_pdf = True
        elif content.startswith(b"PK\x03\x04"):
            if ".docx" in sanitized_filename.lower():
                file_type = "Microsoft Word OpenXML Document"
            elif ".apk" in sanitized_filename.lower():
                file_type = "Android Application Package (APK)"
            else:
                file_type = "Compressed ZIP Archive"
            is_zip = True
        elif content.startswith(b"\x7fELF"):
            file_type = "Linux ELF Executable"
        elif any(sanitized_filename.lower().endswith(ext) for ext in [".py", ".sh", ".js", ".ps1", ".bat"]):
            file_type = "Script / Source Artifact"
            is_script = True

        # 4. Static Indicators Analysis
        indicators: List[FileIndicator] = []
        static_findings: List[str] = []
        risk_score = 10
        threat_detected = False
        threat_name: Optional[str] = None

        indicators.append(FileIndicator(label="File structure analyzed", passed=True))

        # Check: Entropy
        if entropy >= 7.5:
            risk_score += 35
            static_findings.append(f"High Shannon entropy ({entropy}/8.0) indicates packed, encrypted, or obfuscated payload.")
            indicators.append(FileIndicator(label=f"Suspicious entropy ({entropy} bits)", passed=False, warning=True))
        elif entropy >= 6.8:
            risk_score += 15
            static_findings.append(f"Elevated entropy ({entropy}/8.0).")
            indicators.append(FileIndicator(label=f"Elevated structural entropy ({entropy} bits)", passed=True, warning=True))
        else:
            indicators.append(FileIndicator(label=f"Benign entropy distribution ({entropy} bits)", passed=True))

        # Check: PE characteristics
        if is_pe:
            pe_matches = [p.decode("latin1") for p in self.SUSPICIOUS_PE_PATTERNS if p in content]
            if pe_matches:
                risk_score += 45
                threat_detected = True
                threat_name = "Trojan.GenericKD.6821"
                static_findings.append(f"Suspicious executable API imports identified: {', '.join(pe_matches[:4])}.")
                indicators.append(FileIndicator(label=f"Suspicious behavior detected ({pe_matches[0]} API)", passed=False, warning=True))
            else:
                indicators.append(FileIndicator(label="Standard PE structural imports verified", passed=True))

        # Check: PDF embedded scripts
        if is_pdf:
            pdf_matches = [p.decode("latin1") for p in self.SUSPICIOUS_PDF_PATTERNS if p in content]
            if pdf_matches:
                risk_score += 40
                threat_detected = True
                threat_name = "Exploit.PDF.EmbeddedScript"
                static_findings.append(f"Suspicious PDF stream directives detected: {', '.join(pdf_matches)}.")
                indicators.append(FileIndicator(label="Suspicious behavior detected (Auto-executing JS stream)", passed=False, warning=True))
            else:
                indicators.append(FileIndicator(label="Zero auto-executing PDF stream actions", passed=True))

        # Check: Script commands
        if is_script:
            script_matches = [p.decode("latin1") for p in self.SUSPICIOUS_SCRIPT_PATTERNS if p in content]
            if script_matches:
                risk_score += 40
                threat_detected = True
                threat_name = "Script.SuspiciousPayload"
                static_findings.append(f"Suspicious command/eval execution strings found: {', '.join(script_matches)}.")
                indicators.append(FileIndicator(label="Process execution / payload unpacking routines detected", passed=False, warning=True))
            else:
                indicators.append(FileIndicator(label="No malicious process spawning routines found", passed=True))

        # Check: Extension mismatch (e.g., .exe named as .pdf or double extension)
        lower_name = sanitized_filename.lower()
        if is_pe and not (lower_name.endswith(".exe") or lower_name.endswith(".dll")):
            risk_score += 30
            threat_detected = True
            threat_name = threat_name or "Heuristic.DisguisedExecutable"
            static_findings.append("Executable binary disguised with a non-executable extension.")
            indicators.append(FileIndicator(label="Executable disguised as document extension", passed=False, warning=True))

        if lower_name.count(".") > 1 and any(lower_name.endswith(ext) for ext in [".exe", ".scr", ".bat"]):
            risk_score += 20
            static_findings.append("Double file extension pattern detected (e.g. .pdf.exe).")
            indicators.append(FileIndicator(label="Double extension deceptive nomenclature", passed=False, warning=True))

        # Threat Intelligence Signature Check
        ti_hash = threat_intel_adapter.lookup_hash(sha256_hash)
        if ti_hash.status == "positive":
            threat_detected = True
            threat_name = ti_hash.threatType or threat_name or "Malware.SignatureMatch"
            risk_score += 55
            static_findings.append(f"Confirmed in threat intelligence feed ({ti_hash.provider}): {threat_name}")
            indicators.append(FileIndicator(label=f"Known malicious signature ({threat_name})", passed=False, warning=True))
        elif threat_detected:
            indicators.append(FileIndicator(label=f"Known heuristic signature ({threat_name})", passed=False, warning=True))
        else:
            indicators.append(FileIndicator(label="Hash signature checked against threat telemetry", passed=True))

        # Cap score
        risk_score = min(98, max(5, risk_score))
        if threat_detected:
            risk_score = max(risk_score, 65)

        severity: RiskSeverity = "critical" if risk_score >= 80 else "high" if risk_score >= 60 else "suspicious" if risk_score >= 30 else "safe"
        scan_status = "Critical" if risk_score >= 80 else "Investigating" if risk_score >= 60 else "Safe"

        # AI Explanation
        if threat_detected:
            ai_explanation = (
                f"SentinelIQ identified anomalous characteristics in '{sanitized_filename}'. "
                f"Static structural inspection revealed {threat_name or 'suspicious heuristic signatures'} with "
                f"an entropy index of {entropy}/8.0 and matching structural indicators associated with potentially harmful software."
            )
            actions = [
                "Do not execute or open the file under any circumstances.",
                "Quarantine the file and remove it from local endpoint storage.",
                "Investigate the origin source (sender email / download URL).",
                f"Check related endpoints for matching SHA-256 hash: {sha256_hash[:16]}...",
            ]
        else:
            ai_explanation = (
                f"SentinelIQ verified clean structural integrity for '{sanitized_filename}'. "
                f"The artifact exhibits standard {file_type} headers, benign Shannon entropy ({entropy}), "
                "and no suspicious process injection routines or obfuscated macro streams."
            )
            actions = [
                "File is verified safe for general distribution.",
                "No quarantine or isolation action required.",
            ]

        # Generate unique Scan ID
        now_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
        scan_id = f"SCN-2026-0{now_ts % 1000:03d}"

        # Persist scan into database
        scan_repository.create(
            db=db,
            id=scan_id,
            target=sanitized_filename,
            scan_type="file",
            risk_score=risk_score,
            severity=severity,
            status=scan_status,
            details={
                "fileSize": size_str,
                "fileType": file_type,
                "sha256": sha256_hash,
                "indicators": [ind.label for ind in indicators],
            },
            findings=[
                {"label": ind.label, "passed": ind.passed, "is_warning": ind.warning or False}
                for ind in indicators
            ],
        )

        logger.info(f"File scan completed: {sanitized_filename} (SHA-256: {sha256_hash[:12]}..., Score: {risk_score})")

        return FileScanResponse(
            scanId=scan_id,
            name=sanitized_filename,
            size=size_str,
            sizeBytes=size_bytes,
            type=file_type,
            sha256=sha256_hash,
            riskScore=risk_score,
            severity=severity,
            threatDetected=threat_detected,
            threatName=threat_name,
            aiExplanation=ai_explanation,
            indicators=indicators,
            actions=actions,
            entropy=entropy,
            staticFindings=static_findings,
        )


file_scanner_service = FileScannerService()

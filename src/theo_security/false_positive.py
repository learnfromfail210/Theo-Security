"""Privacy-preserving false-positive report creation."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import urllib.parse
import webbrowser
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


GITHUB_REPOSITORY = "learnfromfail210/Theo-Security"
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")


@dataclass(frozen=True)
class FalsePositiveReport:
    sha256: str
    detection: str
    file_name: str
    file_size: int | None
    context: str
    app_version: str
    os_name: str


def sha256_file(path: str | os.PathLike[str], chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_sha256(value: str) -> str:
    value = value.strip()
    if not SHA256_PATTERN.fullmatch(value):
        raise ValueError("SHA-256 must contain exactly 64 hexadecimal characters")
    return value.lower()


def _safe_file_name(path: str | os.PathLike[str] | None) -> str:
    if not path:
        return "unknown"
    return Path(str(path)).name or "unknown"


def create_report(
    *,
    detection: str,
    sha256: str | None = None,
    path: str | os.PathLike[str] | None = None,
    context: str = "",
    app_version: str = "0.1.0",
) -> FalsePositiveReport:
    detection = detection.strip()
    if not detection:
        raise ValueError("Detection or rule is required")

    file_name = "unknown"
    file_size = None
    if path is not None:
        file_path = Path(path)
        file_name = _safe_file_name(file_path)
        if file_path.is_file():
            file_size = file_path.stat().st_size
            if sha256 is None:
                sha256 = sha256_file(file_path)

    if sha256 is None:
        raise ValueError("Provide --hash or a readable --path")

    clean_context = context.strip()
    if len(clean_context) > 4000:
        raise ValueError("Context must be 4000 characters or fewer")

    return FalsePositiveReport(
        sha256=validate_sha256(sha256),
        detection=detection,
        file_name=file_name,
        file_size=file_size,
        context=clean_context,
        app_version=app_version,
        os_name=platform.platform(),
    )


def report_dict(report: FalsePositiveReport) -> dict[str, object]:
    return asdict(report)


def write_report(report: FalsePositiveReport, output: str | os.PathLike[str]) -> Path:
    destination = Path(output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(report_dict(report), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return destination


def issue_title(report: FalsePositiveReport) -> str:
    return f"[False positive] {report.detection}"


def issue_body(report: FalsePositiveReport) -> str:
    size = "unknown" if report.file_size is None else str(report.file_size)
    context = report.context or "No additional context supplied."
    return (
        "## False-positive details\n\n"
        "Do not include the file or file contents.\n\n"
        f"- **SHA-256:** `{report.sha256}`\n"
        f"- **Detection/rule:** {report.detection}\n"
        f"- **File name:** {report.file_name}\n"
        f"- **File size:** {size} bytes\n"
        f"- **Theo Security version:** {report.app_version}\n"
        f"- **Environment:** {report.os_name}\n\n"
        "## Additional context\n\n"
        f"{context}\n"
    )


def issue_url(report: FalsePositiveReport) -> str:
    parameters = urllib.parse.urlencode(
        {
            "title": issue_title(report),
            "body": issue_body(report),
            "labels": "false-positive",
        }
    )
    return f"https://github.com/{GITHUB_REPOSITORY}/issues/new?{parameters}"


def open_issue(report: FalsePositiveReport) -> bool:
    return webbrowser.open(issue_url(report), new=2, autoraise=True)


def open_report_folder(path: Path) -> None:
    if sys.platform == "win32":
        subprocess.run(["explorer", str(path.resolve())], check=False)
    elif sys.platform == "darwin":
        subprocess.run(["open", str(path.resolve())], check=False)
    else:
        subprocess.run(["xdg-open", str(path.resolve())], check=False)


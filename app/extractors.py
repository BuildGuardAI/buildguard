from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass, field
from html import unescape
from io import BytesIO
from pathlib import Path
from typing import Iterable
from xml.etree import ElementTree


TEXT_EXTENSIONS = {
    ".bat",
    ".cfg",
    ".conf",
    ".cs",
    ".css",
    ".csv",
    ".env",
    ".go",
    ".gradle",
    ".ini",
    ".java",
    ".js",
    ".json",
    ".kt",
    ".log",
    ".md",
    ".php",
    ".properties",
    ".ps1",
    ".py",
    ".rb",
    ".rs",
    ".sh",
    ".sql",
    ".ts",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
}

ARCHIVE_EXTENSIONS = {".docx", ".xlsx", ".pptx", ".hwpx", ".zip"}


@dataclass
class ExtractedDocument:
    filename: str
    text: str
    file_count: int = 1
    extracted_files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def extract_document(filename: str, raw: bytes, max_archive_members: int = 200) -> ExtractedDocument:
    suffix = Path(filename).suffix.lower()
    if suffix in ARCHIVE_EXTENSIONS and zipfile.is_zipfile(BytesIO(raw)):
        return _extract_zip_like(filename, raw, max_archive_members=max_archive_members)

    if suffix == ".pdf":
        return _extract_pdf_fallback(filename, raw)

    text = decode_text(raw)
    return ExtractedDocument(filename=filename, text=text, extracted_files=[filename])


def decode_text(raw: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "cp949", "euc-kr"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="replace")


def _extract_zip_like(filename: str, raw: bytes, max_archive_members: int) -> ExtractedDocument:
    suffix = Path(filename).suffix.lower()
    warnings: list[str] = []
    extracted: list[str] = []
    sections: list[str] = []
    member_count = 0

    with zipfile.ZipFile(BytesIO(raw)) as archive:
        names = [name for name in archive.namelist() if not name.endswith("/")]
        if len(names) > max_archive_members:
            warnings.append(f"archive member limit reached: {len(names)} > {max_archive_members}")
            names = names[:max_archive_members]

        for name in names:
            member_count += 1
            if _should_skip_member(name):
                continue
            try:
                member_raw = archive.read(name)
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                warnings.append(f"failed to read archive member: {name}")
                continue

            member_suffix = Path(name).suffix.lower()
            text = ""
            if suffix == ".docx" and name.startswith("word/") and member_suffix == ".xml":
                text = _xml_text(member_raw)
            elif suffix == ".pptx" and name.startswith("ppt/") and member_suffix == ".xml":
                text = _xml_text(member_raw)
            elif suffix == ".xlsx" and name.startswith("xl/") and member_suffix == ".xml":
                text = _xml_text(member_raw)
            elif suffix == ".hwpx" and member_suffix == ".xml":
                text = _xml_text(member_raw)
            elif suffix == ".zip":
                text = _extract_zip_member(name, member_raw, max_archive_members)
            elif member_suffix in TEXT_EXTENSIONS:
                text = decode_text(member_raw)

            text = _normalize_space(text)
            if text:
                extracted.append(name)
                sections.append(f"\n\n--- {name} ---\n{text}")

    if not sections:
        warnings.append("no extractable text found")

    return ExtractedDocument(
        filename=filename,
        text="".join(sections).strip(),
        file_count=member_count,
        extracted_files=extracted,
        warnings=warnings,
    )


def _extract_zip_member(name: str, raw: bytes, max_archive_members: int) -> str:
    suffix = Path(name).suffix.lower()
    if suffix in ARCHIVE_EXTENSIONS and zipfile.is_zipfile(BytesIO(raw)):
        nested = _extract_zip_like(name, raw, max_archive_members=max_archive_members)
        return nested.text
    if suffix in TEXT_EXTENSIONS:
        return decode_text(raw)
    if suffix == ".pdf":
        return _extract_pdf_fallback(name, raw).text
    return ""


def _xml_text(raw: bytes) -> str:
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        return _strip_xml_tags(decode_text(raw))
    parts = [text for text in root.itertext() if text and text.strip()]
    return " ".join(parts)


def _strip_xml_tags(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text)
    return unescape(text)


def _extract_pdf_fallback(filename: str, raw: bytes) -> ExtractedDocument:
    # This is intentionally conservative. For production-grade PDF extraction,
    # plug in pypdf/pdfminer through the offline wheelhouse.
    text = decode_text(raw)
    strings = re.findall(r"[\w가-힣@:/._+\-=#%(){}\[\],; ]{4,}", text)
    extracted = "\n".join(_normalize_space(item) for item in strings if item.strip())
    warnings = ["pdf fallback extraction used; install pypdf/pdfminer for higher quality"]
    return ExtractedDocument(filename=filename, text=extracted, extracted_files=[filename], warnings=warnings)


def _should_skip_member(name: str) -> bool:
    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    if "__MACOSX" in parts:
        return True
    return normalized.startswith("/") or any(part == ".." for part in parts)


def _normalize_space(text: str) -> str:
    lines = [" ".join(line.split()) for line in text.splitlines()]
    return "\n".join(line for line in lines if line)

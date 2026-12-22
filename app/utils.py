"""Pure helper utilities for tax ID validation, queue normalization, tracking, and files."""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Sequence

DEMO_CPF_DIGITS = "12345678900"
DEMO_CPF_FORMATTED = "123.456.789-00"
DEMO_PASSWORD = "1234a"

_ALLOWED_EXTENSIONS = frozenset({".pdf", ".jpg", ".png"})
_MIME_TO_EXTENSION = {
    "application/pdf": ".pdf",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
}


def clean_cpf(value: str | None) -> str:
    """Return only ASCII digits from a CPF string."""
    if not value:
        return ""
    return re.sub(r"\D", "", str(value))


def format_cpf(value: str | None) -> str:
    """Format an 11-digit CPF as XXX.XXX.XXX-XX; otherwise return cleaned digits."""
    digits = clean_cpf(value)
    if len(digits) != 11:
        return digits
    return f"{digits[:3]}.{digits[3:6]}.{digits[6:9]}-{digits[9:]}"


def is_valid_cpf(value: str | None) -> bool:
    """Validate an 11-digit Brazilian CPF using standard mod-11 check digits.

    Note: The synthetic demo CPF ``123.456.789-00`` intentionally returns ``False``
    here and is explicitly allow-listed in the demo flow logic where needed.
    """
    digits = clean_cpf(value)
    if len(digits) != 11:
        return False
    if len(set(digits)) == 1:
        return False

    first_sum = sum(int(digits[i]) * (10 - i) for i in range(9))
    first_digit = (first_sum * 10) % 11
    if first_digit == 10:
        first_digit = 0
    if first_digit != int(digits[9]):
        return False

    second_sum = sum(int(digits[i]) * (11 - i) for i in range(10))
    second_digit = (second_sum * 10) % 11
    if second_digit == 10:
        second_digit = 0
    return second_digit == int(digits[10])


def clean_postal_code(value: str | None) -> str:
    """Return only ASCII digits from a postal code string."""
    if not value:
        return ""
    return re.sub(r"\D", "", str(value))


def is_valid_postal_code(value: str | None) -> bool:
    """Validate that a postal code contains exactly 8 digits."""
    return len(clean_postal_code(value)) == 8


def normalize_queue(value: str | None) -> str:
    """Normalize a routing queue identifier to lowercase snake_case."""
    if not value:
        return ""

    text = unicodedata.normalize("NFKD", str(value)).encode("ascii", "ignore").decode("ascii")
    # Insert underscores at camelCase / acronym boundaries before lowercasing.
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    text = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", text)
    text = re.sub(r"[^a-zA-Z0-9]+", "_", text.lower())
    return re.sub(r"_+", "_", text).strip("_")


def _parse_history(history: Sequence[str] | str | None) -> list[str]:
    if history is None:
        return []
    if isinstance(history, str):
        raw_items = history.split(">")
    else:
        raw_items = [str(item) for item in history]
    return [item.strip() for item in raw_items if item and item.strip()]


def append_screen(history: Sequence[str] | str | None, screen: str) -> list[str]:
    """Append ``screen`` to history without duplicating consecutive identical entries."""
    items = _parse_history(history)
    cleaned = screen.strip() if screen else ""
    if cleaned and (not items or items[-1] != cleaned):
        items.append(cleaned)
    return items


def screen_path(history: Sequence[str] | str | None, current_screen: str | None = None) -> str:
    """Format the visited screen sequence as a `` > `` delimited path."""
    items = append_screen(history, current_screen) if current_screen else _parse_history(history)
    return " > ".join(items)


def detect_safe_extension(
    file_name: str | None = None,
    content: bytes | None = None,
    mime_type: str | None = None,
) -> str:
    """Detect a safe allow-listed extension from magic bytes, MIME type, or filename."""
    if content:
        if content.startswith(b"%PDF-"):
            return ".pdf"
        if content.startswith(b"\xff\xd8\xff"):
            return ".jpg"
        if content.startswith(b"\x89PNG\r\n\x1a\n"):
            return ".png"

    if mime_type:
        normalized_mime = mime_type.split(";", 1)[0].strip().lower()
        if normalized_mime in _MIME_TO_EXTENSION:
            return _MIME_TO_EXTENSION[normalized_mime]

    if file_name:
        suffix = PurePosixPath(file_name.replace("\\", "/")).suffix.lower()
        if suffix == ".jpeg":
            return ".jpg"
        if suffix in _ALLOWED_EXTENSIONS:
            return suffix

    return ".bin"


def sanitize_filename(
    file_name: str | None,
    content: bytes | None = None,
    mime_type: str | None = None,
    index: int = 1,
) -> str:
    """Strip directory components and unsafe characters while applying a safe extension."""
    ext = detect_safe_extension(file_name=file_name, content=content, mime_type=mime_type)
    stem = ""
    if file_name:
        base = PurePosixPath(file_name.replace("\\", "/")).stem
        stem = re.sub(r"[^a-zA-Z0-9_-]+", "_", base).strip("_")[:48]
    if not stem:
        stem = f"document_{index}"
    return f"{stem}{ext}"


def sanitize_file_name_part(value: str | None, fallback: str = "User") -> str:
    """Normalize a label/name fragment for safe Google Drive filenames."""
    if not value:
        return fallback
    ascii_text = unicodedata.normalize("NFKD", str(value)).encode("ascii", "ignore").decode("ascii")
    cleaned = re.sub(r"[^a-zA-Z0-9\s_-]+", " ", ascii_text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" ._-")
    return cleaned or fallback


def format_current_date(dt: datetime | None = None) -> str:
    """Format a date as ``DD/MM/YYYY`` for text summaries and Ficha Cadastral."""
    current = dt if dt is not None else datetime.now(timezone.utc)
    return current.strftime("%d/%m/%Y")


def format_file_date(dt: datetime | None = None) -> str:
    """Format a date as ``DD-MM-YYYY`` for filename-safe archival naming."""
    current = dt if dt is not None else datetime.now(timezone.utc)
    return current.strftime("%d-%m-%Y")

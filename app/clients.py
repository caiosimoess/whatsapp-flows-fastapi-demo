"""Decoupled async HTTP clients and in-memory document storage adapter."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from dataclasses import dataclass

import httpx

from app.utils import clean_postal_code, detect_safe_extension, sanitize_filename


class PostalCodeServiceError(RuntimeError):
    """Raised when the postal code lookup service fails or returns an unexpected error."""


class MediaDownloadError(RuntimeError):
    """Raised when downloading encrypted media from a CDN URL fails."""


@dataclass(frozen=True, slots=True)
class PostalCodeResult:
    """Normalized address details returned by the async postal code client."""

    postal_code: str
    city: str
    state: str
    neighborhood: str = ""
    street: str = ""


class PostalCodeClient:
    """Example async client demonstrating decoupled httpx.AsyncClient usage.

    Supports both base URLs (``{base_url}/postal-codes/{digits}``) and URL templates
    containing ``{cep}``, ``{{cep}}``, ``{postal_code}``, or ``{{postal_code}}``
    (for example ``https://viacep.com.br/ws/{cep}/json/``), automatically mapping
    ViaCEP response fields (``localidade``, ``uf``, ``bairro``, ``logradouro``, ``erro``).
    """

    _URL_PLACEHOLDERS = ("{{cep}}", "{cep}", "{{postal_code}}", "{postal_code}")

    def __init__(self, http_client: httpx.AsyncClient, base_url: str) -> None:
        self._http_client = http_client
        self._base_url = base_url.strip()

    def _build_url(self, digits: str) -> str:
        if any(placeholder in self._base_url for placeholder in self._URL_PLACEHOLDERS):
            url = self._base_url
            for placeholder in self._URL_PLACEHOLDERS:
                url = url.replace(placeholder, digits)
            return url
        return f"{self._base_url.rstrip('/')}/postal-codes/{digits}"

    async def lookup_postal_code(self, postal_code: str) -> PostalCodeResult | None:
        """Look up an 8-digit postal code; return None when not found."""
        digits = clean_postal_code(postal_code)
        if len(digits) != 8:
            return None

        url = self._build_url(digits)
        try:
            response = await self._http_client.get(url)
        except httpx.HTTPError as exc:
            raise PostalCodeServiceError("Unable to reach postal code lookup service.") from exc

        if response.status_code == 404:
            return None
        if response.status_code >= 400:
            raise PostalCodeServiceError(
                f"Postal code lookup service returned HTTP {response.status_code}."
            )

        try:
            data = response.json()
        except ValueError as exc:
            raise PostalCodeServiceError("Postal code lookup returned invalid JSON.") from exc

        if (
            not isinstance(data, dict)
            or data.get("not_found") is True
            or data.get("erro") in (True, "true", "True")
        ):
            return None

        city = str(data.get("city") or data.get("localidade") or "").strip()
        state = str(data.get("state") or data.get("uf") or "").strip()
        if not city or not state:
            raise PostalCodeServiceError("Postal code lookup response is missing city or state.")

        return PostalCodeResult(
            postal_code=digits,
            city=city,
            state=state,
            neighborhood=str(data.get("neighborhood") or data.get("bairro") or "").strip(),
            street=str(data.get("street") or data.get("logradouro") or "").strip(),
        )


class MediaDownloadClient:
    """Async client that fetches encrypted media bytes from WhatsApp CDN URLs."""

    def __init__(self, http_client: httpx.AsyncClient) -> None:
        self._http_client = http_client

    async def download_media(self, cdn_url: str) -> bytes:
        """Download raw encrypted media bytes from an HTTPS CDN URL."""
        if not isinstance(cdn_url, str) or not cdn_url.startswith("https://"):
            raise MediaDownloadError("Media CDN URL must use HTTPS.")

        try:
            response = await self._http_client.get(cdn_url)
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise MediaDownloadError("Failed to download encrypted media from CDN.") from exc

        return response.content


@dataclass(frozen=True, slots=True)
class StoredDocument:
    """Metadata and decrypted content captured by the in-memory storage mock."""

    document_id: str
    file_name: str
    extension: str
    size_bytes: int
    sha256_hex: str
    user_tax_id: str
    summary: str
    content: bytes


class InMemoryDocumentStorageClient:
    """Mock async storage adapter replacing external object storage in this demo."""

    def __init__(self) -> None:
        self.documents: list[StoredDocument] = []

    async def store_document(
        self,
        *,
        file_name: str | None,
        content: bytes,
        mime_type: str | None,
        user_tax_id: str,
        summary: str,
    ) -> StoredDocument:
        """Persist a verified, decrypted document in memory using an async interface."""
        await asyncio.sleep(0)
        index = len(self.documents) + 1
        extension = detect_safe_extension(file_name=file_name, content=content, mime_type=mime_type)
        safe_name = sanitize_filename(
            file_name=file_name,
            content=content,
            mime_type=mime_type,
            index=index,
        )
        record = StoredDocument(
            document_id=str(uuid.uuid4()),
            file_name=safe_name,
            extension=extension,
            size_bytes=len(content),
            sha256_hex=hashlib.sha256(content).hexdigest(),
            user_tax_id=user_tax_id,
            summary=summary,
            content=content,
        )
        self.documents.append(record)
        return record

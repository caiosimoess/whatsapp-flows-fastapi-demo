"""Decoupled async HTTP clients and in-memory document storage adapter."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import uuid
from dataclasses import dataclass
from typing import Any, Sequence

import httpx

from app.config import Settings
from app.utils import clean_postal_code, detect_safe_extension, sanitize_filename

logger = logging.getLogger(__name__)

GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
DRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files"
_DRIVE_MULTIPART_BOUNDARY = "-------whatsapp_flows_drive_boundary"


class PostalCodeServiceError(RuntimeError):
    """Raised when the postal code lookup service fails or returns an unexpected error."""


class MediaDownloadError(RuntimeError):
    """Raised when downloading encrypted media from a CDN URL fails."""


class GoogleDriveError(RuntimeError):
    """Raised when Google OAuth2 token exchange or Drive multipart upload fails."""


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


class GoogleDriveClient:
    """Async Google Drive v3 client using OAuth2 refresh-token multipart uploads."""

    def __init__(self, http_client: httpx.AsyncClient, settings: Settings) -> None:
        self._http_client = http_client
        self._settings = settings

    @staticmethod
    def _read_json(response: httpx.Response) -> dict[str, Any]:
        try:
            payload = response.json()
        except ValueError:
            return {}
        return payload if isinstance(payload, dict) else {}

    async def get_access_token(self) -> str:
        """Exchange the configured OAuth2 refresh token for a short-lived access token."""
        try:
            response = await self._http_client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "client_id": self._settings.google_client_id.strip(),
                    "client_secret": self._settings.google_client_secret.strip(),
                    "refresh_token": self._settings.google_refresh_token.strip(),
                    "grant_type": "refresh_token",
                },
            )
        except httpx.HTTPError as exc:
            raise GoogleDriveError("Unable to reach Google OAuth2 token endpoint.") from exc

        token_data = self._read_json(response)
        access_token = token_data.get("access_token")
        if response.status_code >= 400 or not isinstance(access_token, str) or not access_token:
            logger.error("Google OAuth2 token exchange failed: status=%s", response.status_code)
            raise GoogleDriveError(
                f"Google OAuth2 authentication failed (HTTP {response.status_code})."
            )
        return access_token

    async def upload_buffer(
        self,
        *,
        file_bytes: bytes,
        file_name: str,
        mime_type: str,
        access_token: str,
        folder_id: str | None = None,
    ) -> dict[str, Any]:
        """Upload a raw byte buffer to Google Drive via ``multipart/related`` upload."""
        target_folder_id = (
            folder_id if folder_id is not None else self._settings.google_drive_folder_id
        ).strip()
        metadata: dict[str, Any] = {"name": file_name}
        if target_folder_id:
            metadata["parents"] = [target_folder_id]

        meta_part = (
            f"--{_DRIVE_MULTIPART_BOUNDARY}\r\n"
            "Content-Type: application/json; charset=UTF-8\r\n\r\n"
            f"{json.dumps(metadata, ensure_ascii=False)}\r\n"
            f"--{_DRIVE_MULTIPART_BOUNDARY}\r\n"
            f"Content-Type: {mime_type}\r\n\r\n"
        ).encode("utf-8")
        end_part = f"\r\n--{_DRIVE_MULTIPART_BOUNDARY}--".encode("utf-8")
        body = meta_part + file_bytes + end_part

        try:
            response = await self._http_client.post(
                DRIVE_UPLOAD_URL,
                params={"uploadType": "multipart", "fields": "id,name,webViewLink"},
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Content-Type": f"multipart/related; boundary={_DRIVE_MULTIPART_BOUNDARY}",
                },
                content=body,
            )
        except httpx.HTTPError as exc:
            raise GoogleDriveError("Unable to reach Google Drive upload endpoint.") from exc

        if response.status_code >= 400:
            logger.error("Google Drive upload failed: status=%s", response.status_code)
            raise GoogleDriveError(
                f"Google Drive upload failed (HTTP {response.status_code})."
            )
        return self._read_json(response)

    async def upload_intake_bundle(
        self,
        *,
        base_name: str,
        ficha_text: str,
        documents: Sequence[tuple[bytes, str, str]],
        doc_type_label: str = "Documento",
        folder_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Upload ``Ficha Cadastral.txt`` and decrypted documents using one OAuth2 token."""
        access_token = await self.get_access_token()
        results: list[dict[str, Any]] = []

        ficha_result = await self.upload_buffer(
            file_bytes=ficha_text.encode("utf-8"),
            file_name=f"{base_name} - Ficha Cadastral.txt",
            mime_type="text/plain; charset=utf-8",
            access_token=access_token,
            folder_id=folder_id,
        )
        results.append(ficha_result)

        total = len(documents)
        for index, (content_bytes, extension, mime_type) in enumerate(documents):
            suffix = f" ({index + 1})" if total > 1 else ""
            doc_result = await self.upload_buffer(
                file_bytes=content_bytes,
                file_name=f"{base_name} - {doc_type_label}{suffix}{extension}",
                mime_type=mime_type,
                access_token=access_token,
                folder_id=folder_id,
            )
            results.append(doc_result)

        return results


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
        self.fichas: list[StoredDocument] = []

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

    async def store_ficha(
        self,
        *,
        file_name: str,
        content_text: str,
        user_tax_id: str,
        summary: str,
    ) -> StoredDocument:
        """Persist the generated ``Ficha Cadastral.txt`` summary in memory."""
        await asyncio.sleep(0)
        content_bytes = content_text.encode("utf-8")
        record = StoredDocument(
            document_id=str(uuid.uuid4()),
            file_name=file_name,
            extension=".txt",
            size_bytes=len(content_bytes),
            sha256_hex=hashlib.sha256(content_bytes).hexdigest(),
            user_tax_id=user_tax_id,
            summary=summary,
            content=content_bytes,
        )
        self.fichas.append(record)
        return record

"""FastAPI entrypoint for the Meta WhatsApp Flows Data API v3.0 demo backend."""

from __future__ import annotations

import base64
import json
from contextlib import asynccontextmanager
from typing import AsyncIterator

import httpx
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from app.clients import (
    GoogleDriveClient,
    InMemoryDocumentStorageClient,
    MediaDownloadClient,
    PostalCodeClient,
)
from app.config import Settings, get_settings
from app.crypto import (
    decrypt_aes_key,
    decrypt_flow_payload,
    encrypt_response,
    load_private_key,
    verify_hub_signature,
)
from app.flow import handle_logic

ENCRYPTED_ENVELOPE_KEYS = ("encrypted_flow_data", "encrypted_aes_key", "initial_vector")


def _resolve_settings(request: Request) -> Settings:
    override = getattr(request.app.state, "settings", None)
    return override if isinstance(override, Settings) else get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage a shared httpx.AsyncClient across application lifespan."""
    settings = getattr(app.state, "settings", None) or get_settings()

    owns_http_client = not hasattr(app.state, "http_client") or app.state.http_client is None
    if owns_http_client:
        app.state.http_client = httpx.AsyncClient(
            timeout=httpx.Timeout(settings.http_timeout_seconds)
        )

    if not hasattr(app.state, "storage_client") or app.state.storage_client is None:
        app.state.storage_client = InMemoryDocumentStorageClient()

    try:
        yield
    finally:
        if owns_http_client and app.state.http_client is not None:
            await app.state.http_client.aclose()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description=(
            "Public portfolio reference implementation for a stateless Python/FastAPI "
            "backend powering Meta WhatsApp Flows (Schema v7.3 / Data API v3.0)."
        ),
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allow_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    @application.get("/", tags=["health"])
    async def healthcheck(request: Request) -> dict[str, str]:
        """Return service health and supported WhatsApp Flows protocol versions."""
        current = _resolve_settings(request)
        return {
            "status": "ok",
            "service": current.app_name,
            "flow_schema_version": "7.3",
            "data_api_version": "3.0",
        }

    @application.post("/process", tags=["flows"])
    async def process_flow(request: Request):
        """Process encrypted Meta WhatsApp Flows requests or plaintext debug payloads."""
        current = _resolve_settings(request)
        raw_body = await request.body()

        app_secret = current.meta_app_secret.strip()
        if app_secret and not verify_hub_signature(
            raw_body,
            request.headers.get("X-Hub-Signature-256"),
            app_secret,
        ):
            return JSONResponse(
                status_code=403,
                content={"detail": "Invalid X-Hub-Signature-256 signature."},
            )

        try:
            body = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return JSONResponse(
                status_code=422,
                content={"detail": "Request body must be valid JSON."},
            )

        if not isinstance(body, dict):
            return JSONResponse(
                status_code=422,
                content={"detail": "Request body must be a JSON object."},
            )

        http_client: httpx.AsyncClient = request.app.state.http_client
        storage_client: InMemoryDocumentStorageClient = request.app.state.storage_client
        postal_client = PostalCodeClient(
            http_client=http_client,
            base_url=current.postal_code_api_base_url,
        )
        media_client = MediaDownloadClient(http_client=http_client)
        drive_client = GoogleDriveClient(http_client=http_client, settings=current)

        if all(key in body for key in ENCRYPTED_ENVELOPE_KEYS):
            private_key = getattr(request.app.state, "private_key", None)
            if private_key is None:
                if not current.flow_private_key:
                    return PlainTextResponse(
                        content="Server RSA private key is not configured.",
                        status_code=500,
                    )
                try:
                    private_key = load_private_key(
                        current.flow_private_key,
                        passphrase=current.flow_private_key_passphrase or None,
                    )
                except ValueError:
                    return PlainTextResponse(
                        content="Server RSA private key configuration is invalid.",
                        status_code=500,
                    )

            try:
                iv_bytes = base64.b64decode(body["initial_vector"], validate=True)
                aes_key = decrypt_aes_key(private_key, body["encrypted_aes_key"])
                decrypted_payload = decrypt_flow_payload(
                    aes_key,
                    iv_bytes,
                    body["encrypted_flow_data"],
                )
            except (InvalidTag, ValueError):
                return PlainTextResponse(
                    content="Failed to decrypt flow payload.",
                    status_code=421,
                )

            try:
                response_payload = await handle_logic(
                    decrypted_payload,
                    settings=current,
                    postal_client=postal_client,
                    media_client=media_client,
                    storage_client=storage_client,
                    drive_client=drive_client,
                )
            except ValueError as exc:
                return PlainTextResponse(content=str(exc), status_code=400)

            encrypted_response = encrypt_response(response_payload, aes_key, iv_bytes)
            return PlainTextResponse(content=encrypted_response, status_code=200)

        if "action" in body:
            if not current.allow_plaintext_debug:
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Plaintext debug mode is disabled."},
                )
            try:
                response_payload = await handle_logic(
                    body,
                    settings=current,
                    postal_client=postal_client,
                    media_client=media_client,
                    storage_client=storage_client,
                    drive_client=drive_client,
                )
            except ValueError as exc:
                return JSONResponse(status_code=400, content={"detail": str(exc)})
            return JSONResponse(status_code=200, content=response_payload)

        return JSONResponse(
            status_code=422,
            content={"detail": "Missing encrypted envelope fields or debug action."},
        )

    return application


app = create_app()

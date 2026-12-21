"""Offline pytest fixtures and in-memory Meta WhatsApp Flows simulators."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from typing import Any, AsyncIterator

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.clients import InMemoryDocumentStorageClient
from app.config import Settings
from app.crypto import flip_iv
from main import app

SYNTHETIC_POSTAL_CODES = {
    "01310100": {
        "city": "Sao Paulo",
        "state": "SP",
        "neighborhood": "Bela Vista",
        "street": "Avenida Paulista",
    },
    "20040020": {
        "city": "Rio de Janeiro",
        "state": "RJ",
        "neighborhood": "Centro",
        "street": "Avenida Rio Branco",
    },
}


@dataclass(frozen=True, slots=True)
class SimulatedMediaUpload:
    """Simulated Meta CDN encrypted payload and matching encryption_metadata."""

    cdn_url: str
    file_name: str
    mime_type: str
    plaintext: bytes
    encrypted_with_hmac: bytes
    encryption_metadata: dict[str, str]

    def to_document_picker_item(self) -> dict[str, Any]:
        return {
            "media_id": "demo-media-1",
            "cdn_url": self.cdn_url,
            "file_name": self.file_name,
            "mime_type": self.mime_type,
            "encryption_metadata": dict(self.encryption_metadata),
        }


class MetaFlowCryptoSimulator:
    """Offline client-side simulator for Meta WhatsApp Flows Data API v3.0."""

    def __init__(self, public_key: RSAPublicKey) -> None:
        self._public_key = public_key

    def encrypt_request(
        self,
        payload: dict[str, Any],
        *,
        aes_key_bytes: int = 16,
    ) -> tuple[dict[str, str], bytes, bytes]:
        """Encrypt a Flow request payload and return (envelope, aes_key, iv)."""
        aes_key = os.urandom(aes_key_bytes)
        iv = os.urandom(16)

        encrypted_aes_key = self._public_key.encrypt(
            aes_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        raw_payload = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        encrypted_flow_data = AESGCM(aes_key).encrypt(iv, raw_payload, None)

        envelope = {
            "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode("ascii"),
            "encrypted_flow_data": base64.b64encode(encrypted_flow_data).decode("ascii"),
            "initial_vector": base64.b64encode(iv).decode("ascii"),
        }
        return envelope, aes_key, iv

    @staticmethod
    def decrypt_response(encrypted_response_b64: str, aes_key: bytes, iv: bytes) -> dict[str, Any]:
        """Decrypt a Base64 AES-GCM Flow response using flip_iv(iv)."""
        ciphertext = base64.b64decode(encrypted_response_b64, validate=True)
        plaintext = AESGCM(aes_key).decrypt(flip_iv(iv), ciphertext, None)
        return json.loads(plaintext.decode("utf-8"))


class MetaMediaSimulator:
    """Offline simulator for Meta WhatsApp Flows CDN media encryption."""

    @staticmethod
    def encrypt_media(
        plaintext: bytes,
        *,
        cdn_url: str = "https://cdn.whatsapp.example.test/media/sample-doc",
        file_name: str = "proof.pdf",
        mime_type: str = "application/pdf",
        encryption_key: bytes | None = None,
        hmac_key: bytes | None = None,
        iv: bytes | None = None,
    ) -> SimulatedMediaUpload:
        enc_key = encryption_key if encryption_key is not None else os.urandom(32)
        mac_key = hmac_key if hmac_key is not None else os.urandom(32)
        init_vec = iv if iv is not None else os.urandom(16)

        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()

        encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(init_vec)).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()

        hmac_tag = hmac.new(mac_key, init_vec + ciphertext, hashlib.sha256).digest()[:10]
        encrypted_with_hmac = ciphertext + hmac_tag

        metadata = {
            "encryption_key": base64.b64encode(enc_key).decode("ascii"),
            "iv": base64.b64encode(init_vec).decode("ascii"),
            "hmac_key": base64.b64encode(mac_key).decode("ascii"),
            "encrypted_hash": base64.b64encode(
                hashlib.sha256(encrypted_with_hmac).digest()
            ).decode("ascii"),
            "plaintext_hash": base64.b64encode(hashlib.sha256(plaintext).digest()).decode("ascii"),
        }
        return SimulatedMediaUpload(
            cdn_url=cdn_url,
            file_name=file_name,
            mime_type=mime_type,
            plaintext=plaintext,
            encrypted_with_hmac=encrypted_with_hmac,
            encryption_metadata=metadata,
        )


@pytest.fixture(scope="session")
def rsa_private_key() -> RSAPrivateKey:
    """Generate an ephemeral 2048-bit RSA private key exclusively in memory."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def rsa_private_key_pem(rsa_private_key: RSAPrivateKey) -> str:
    """Export the ephemeral session RSA private key as an unencrypted PEM string."""
    return rsa_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


@pytest.fixture(scope="session")
def flow_simulator(rsa_private_key: RSAPrivateKey) -> MetaFlowCryptoSimulator:
    return MetaFlowCryptoSimulator(rsa_private_key.public_key())


@pytest.fixture
def media_simulator() -> MetaMediaSimulator:
    return MetaMediaSimulator()


@pytest.fixture
def media_registry() -> dict[str, bytes]:
    """Mutable map of synthetic CDN URL -> encrypted bytes for offline MockTransport."""
    return {}


@pytest.fixture
def demo_settings() -> Settings:
    return Settings(
        _env_file=None,
        allow_plaintext_debug=True,
        enable_priority_support=True,
        enable_billing_option=True,
        enable_cancellation_option=True,
        postal_code_api_base_url="https://postal-lookup.example.test",
    )


@pytest.fixture
def storage_client() -> InMemoryDocumentStorageClient:
    return InMemoryDocumentStorageClient()


@pytest.fixture
async def asgi_client(
    rsa_private_key: RSAPrivateKey,
    demo_settings: Settings,
    storage_client: InMemoryDocumentStorageClient,
    media_registry: dict[str, bytes],
) -> AsyncIterator[httpx.AsyncClient]:
    """Yield an offline httpx.AsyncClient wired to FastAPI via ASGITransport."""

    def mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "postal-lookup.example.test" and request.url.path.startswith(
            "/postal-codes/"
        ):
            code = request.url.path.rsplit("/", 1)[-1]
            if code in SYNTHETIC_POSTAL_CODES:
                return httpx.Response(200, json=SYNTHETIC_POSTAL_CODES[code])
            return httpx.Response(404, json={"not_found": True})

        url_str = str(request.url)
        if url_str in media_registry:
            return httpx.Response(
                200,
                content=media_registry[url_str],
                headers={"content-type": "application/octet-stream"},
            )
        return httpx.Response(404, content=b"not found")

    mock_http_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

    app.state.settings = demo_settings
    app.state.private_key = rsa_private_key
    app.state.http_client = mock_http_client
    app.state.storage_client = storage_client

    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client
    finally:
        await mock_http_client.aclose()
        for attr in ("settings", "private_key", "http_client", "storage_client"):
            if hasattr(app.state, attr):
                delattr(app.state, attr)

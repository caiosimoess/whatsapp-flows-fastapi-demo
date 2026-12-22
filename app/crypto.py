"""Meta WhatsApp Flows Data API v3.0 & CDN Media cryptography primitives."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VALID_AES_KEY_SIZES = frozenset({16, 24, 32})
MEDIA_AES_KEY_SIZE = 32
MEDIA_IV_SIZE = 16
MEDIA_HMAC_SIZE = 10
AES_BLOCK_SIZE_BITS = 128
AES_BLOCK_SIZE_BYTES = 16


def _b64decode_strict(value: str, label: str) -> bytes:
    """Decode a Base64 string, raising a clear ValueError on invalid input."""
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Invalid base64 value for {label}.") from exc


def normalize_pem(pem: str) -> str:
    """Normalize multiline or escaped-newline PEM strings from environment variables."""
    if not isinstance(pem, str):
        raise ValueError("PEM private key must be a string.")

    cleaned = pem.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {'"', "'"}:
        cleaned = cleaned[1:-1].strip()

    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = cleaned.replace("\\n", "\n").strip()

    if not cleaned:
        raise ValueError("PEM private key cannot be empty.")

    return f"{cleaned}\n"


def load_private_key(pem_raw: str, passphrase: str | None = None) -> RSAPrivateKey:
    """Load an RSA private key from a normalized PEM string."""
    normalized = normalize_pem(pem_raw)
    password_bytes = passphrase.encode("utf-8") if passphrase else None

    try:
        key = serialization.load_pem_private_key(
            normalized.encode("utf-8"),
            password=password_bytes,
        )
    except (ValueError, TypeError) as exc:
        raise ValueError("Failed to load RSA private key from PEM.") from exc

    if not isinstance(key, RSAPrivateKey):
        raise ValueError("Loaded private key is not an RSA private key.")

    return key


def decrypt_aes_key(private_key: RSAPrivateKey, encrypted_aes_key_b64: str) -> bytes:
    """Decrypt the request AES key using RSA-OAEP with MGF1(SHA-256) and SHA-256."""
    encrypted_key = _b64decode_strict(encrypted_aes_key_b64, "encrypted_aes_key")
    aes_key = private_key.decrypt(
        encrypted_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    if len(aes_key) not in VALID_AES_KEY_SIZES:
        raise ValueError(f"Unsupported AES key length: {len(aes_key)} bytes.")
    return aes_key


def decrypt_flow_payload(
    aes_key: bytes,
    iv: bytes | str,
    encrypted_flow_data_b64: str,
) -> dict[str, Any]:
    """Decrypt an AES-GCM Meta Flow request payload and parse its JSON object.

    Lets ``cryptography.exceptions.InvalidTag`` propagate on tampered ciphertext
    or authentication tag failure so callers can respond with HTTP 421.
    """
    if len(aes_key) not in VALID_AES_KEY_SIZES:
        raise ValueError(f"Unsupported AES key length: {len(aes_key)} bytes.")

    iv_bytes = _b64decode_strict(iv, "initial_vector") if isinstance(iv, str) else iv
    ciphertext_with_tag = _b64decode_strict(encrypted_flow_data_b64, "encrypted_flow_data")

    plaintext_bytes = AESGCM(aes_key).decrypt(iv_bytes, ciphertext_with_tag, None)
    try:
        parsed = json.loads(plaintext_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Decrypted flow payload is not valid UTF-8 JSON.") from exc

    if not isinstance(parsed, dict):
        raise ValueError("Decrypted flow payload must be a JSON object.")

    return parsed


def flip_iv(iv: bytes) -> bytes:
    """Invert every byte of the initialization vector using bitwise XOR with 0xFF."""
    return bytes(byte ^ 0xFF for byte in iv)


def encrypt_response(payload: dict[str, Any], aes_key: bytes, iv: bytes) -> str:
    """Encrypt a response payload with AES-GCM using flip_iv(iv) and encode as Base64."""
    if len(aes_key) not in VALID_AES_KEY_SIZES:
        raise ValueError(f"Unsupported AES key length: {len(aes_key)} bytes.")

    compact_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    encrypted = AESGCM(aes_key).encrypt(flip_iv(iv), compact_json, None)
    return base64.b64encode(encrypted).decode("ascii")


def decrypt_flow_media(
    *,
    encryption_key_b64: str,
    iv_b64: str,
    hmac_key_b64: str,
    encrypted_hash_b64: str,
    plaintext_hash_b64: str,
    encrypted_with_hmac: bytes,
) -> bytes:
    """Verify and decrypt Meta WhatsApp Flows CDN media bytes.

    Verification sequence:
    1. Constant-time SHA-256 check on ``encrypted_with_hmac``.
    2. Constant-time 10-byte HMAC-SHA256 check over ``iv + ciphertext``.
    3. AES-256-CBC decryption and PKCS7 (128-bit) unpadding.
    4. Constant-time SHA-256 check on decrypted plaintext.
    """
    encryption_key = _b64decode_strict(encryption_key_b64, "encryption_key")
    iv = _b64decode_strict(iv_b64, "iv")
    hmac_key = _b64decode_strict(hmac_key_b64, "hmac_key")
    expected_encrypted_hash = _b64decode_strict(encrypted_hash_b64, "encrypted_hash")
    expected_plaintext_hash = _b64decode_strict(plaintext_hash_b64, "plaintext_hash")

    if len(encryption_key) != MEDIA_AES_KEY_SIZE:
        raise ValueError(
            f"Media encryption_key must be {MEDIA_AES_KEY_SIZE} bytes (AES-256), "
            f"got {len(encryption_key)}."
        )
    if len(iv) != MEDIA_IV_SIZE:
        raise ValueError(f"Media iv must be {MEDIA_IV_SIZE} bytes, got {len(iv)}.")
    if len(encrypted_with_hmac) <= MEDIA_HMAC_SIZE:
        raise ValueError("Encrypted media payload is too short to contain HMAC tag.")

    # Step 1: Verify SHA-256 of the entire downloaded encrypted blob (ciphertext || hmac10).
    actual_encrypted_hash = hashlib.sha256(encrypted_with_hmac).digest()
    if not hmac.compare_digest(actual_encrypted_hash, expected_encrypted_hash):
        raise ValueError("Encrypted media SHA-256 hash mismatch.")

    # Step 2: Split ciphertext and 10-byte truncated HMAC-SHA256 tag, then verify.
    ciphertext = encrypted_with_hmac[:-MEDIA_HMAC_SIZE]
    received_hmac = encrypted_with_hmac[-MEDIA_HMAC_SIZE:]
    expected_hmac = hmac.new(hmac_key, iv + ciphertext, hashlib.sha256).digest()[:MEDIA_HMAC_SIZE]
    if not hmac.compare_digest(expected_hmac, received_hmac):
        raise ValueError("Encrypted media HMAC-SHA256 verification failed.")

    # Step 3: Decrypt with AES-256-CBC and strip PKCS7 (128-bit) padding.
    if len(ciphertext) == 0 or len(ciphertext) % AES_BLOCK_SIZE_BYTES != 0:
        raise ValueError("Encrypted media ciphertext length is not a multiple of AES block size.")

    decryptor = Cipher(algorithms.AES(encryption_key), modes.CBC(iv)).decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(AES_BLOCK_SIZE_BITS).unpadder()
    try:
        plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
    except ValueError as exc:
        raise ValueError("Invalid PKCS7 padding in decrypted media.") from exc

    # Step 4: Verify SHA-256 of decrypted plaintext.
    actual_plaintext_hash = hashlib.sha256(plaintext).digest()
    if not hmac.compare_digest(actual_plaintext_hash, expected_plaintext_hash):
        raise ValueError("Decrypted media plaintext SHA-256 hash mismatch.")

    return plaintext


def verify_hub_signature(
    raw_body: bytes,
    signature_header: str | None,
    app_secret: str,
) -> bool:
    """Verify Meta's ``X-Hub-Signature-256`` HMAC-SHA256 webhook signature header."""
    if not signature_header or not isinstance(signature_header, str) or not app_secret:
        return False

    cleaned = signature_header.strip().lower()
    if not cleaned.startswith("sha256="):
        return False

    expected_digest = hmac.new(
        app_secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    expected = f"sha256={expected_digest}"
    return hmac.compare_digest(expected, cleaned)

"""Unit tests for Meta WhatsApp Flows request/response and CDN media cryptography."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto import (
    decrypt_aes_key,
    decrypt_flow_media,
    decrypt_flow_payload,
    encrypt_response,
    flip_iv,
    load_private_key,
    normalize_pem,
    verify_hub_signature,
)


class TestPemAndRsaOaep:
    def test_normalize_pem_handles_escaped_newlines_and_quotes(
        self, rsa_private_key_pem: str
    ) -> None:
        escaped = '"' + rsa_private_key_pem.strip().replace("\n", "\\n") + '"'
        normalized = normalize_pem(escaped)
        assert normalized.startswith("-----BEGIN PRIVATE KEY-----\n")
        assert normalized.endswith("-----END PRIVATE KEY-----\n")
        assert "\\n" not in normalized

    def test_normalize_pem_rejects_empty_input(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            normalize_pem("   ")

    def test_load_private_key_multiline_and_escaped(self, rsa_private_key_pem: str) -> None:
        key_multiline = load_private_key(rsa_private_key_pem)
        escaped = rsa_private_key_pem.strip().replace("\n", "\\n")
        key_escaped = load_private_key(escaped)

        assert key_multiline.key_size == 2048
        assert key_escaped.key_size == 2048

    def test_load_private_key_with_passphrase(self) -> None:
        ephemeral = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        encrypted_pem = ephemeral.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(b"demo-passphrase"),
        ).decode("utf-8")

        loaded = load_private_key(encrypted_pem, passphrase="demo-passphrase")
        assert loaded.key_size == 2048

    def test_load_private_key_rejects_invalid_pem(self) -> None:
        with pytest.raises(ValueError, match="Failed to load"):
            load_private_key("NOT A VALID PEM")

    @pytest.mark.parametrize("aes_key_bytes", [16, 32])
    def test_rsa_oaep_and_aes_gcm_roundtrip(
        self,
        rsa_private_key,
        flow_simulator,
        aes_key_bytes: int,
    ) -> None:
        request_payload = {
            "version": "3.0",
            "action": "data_exchange",
            "screen": "intake_form",
            "data": {"full_name": "Ana Silva — São Paulo"},
        }
        envelope, aes_key, iv = flow_simulator.encrypt_request(
            request_payload, aes_key_bytes=aes_key_bytes
        )

        recovered_key = decrypt_aes_key(rsa_private_key, envelope["encrypted_aes_key"])
        assert recovered_key == aes_key
        assert len(recovered_key) == aes_key_bytes

        decrypted_request = decrypt_flow_payload(
            recovered_key, iv, envelope["encrypted_flow_data"]
        )
        assert decrypted_request == request_payload

        response_payload = {"screen": "upload_doc", "data": {"msg": "Envio concluído"}}
        encrypted_response_b64 = encrypt_response(response_payload, recovered_key, iv)
        decrypted_response = flow_simulator.decrypt_response(
            encrypted_response_b64, aes_key, iv
        )
        assert decrypted_response == response_payload

    def test_rsa_oaep_wrong_private_key_rejected(self, flow_simulator) -> None:
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        envelope, _, _ = flow_simulator.encrypt_request({"action": "ping"})
        with pytest.raises(ValueError):
            decrypt_aes_key(other_key, envelope["encrypted_aes_key"])


class TestAesGcmAndIvFlip:
    def test_flip_iv_is_bitwise_xor_0xff_and_involution(self) -> None:
        iv = bytes(range(16))
        flipped = flip_iv(iv)
        assert flipped == bytes(b ^ 0xFF for b in iv)
        assert flip_iv(flipped) == iv

    def test_tampered_ciphertext_raises_invalid_tag(self, flow_simulator) -> None:
        envelope, aes_key, iv = flow_simulator.encrypt_request({"action": "ping"}, aes_key_bytes=16)
        raw = bytearray(base64.b64decode(envelope["encrypted_flow_data"]))
        raw[0] ^= 0x01
        tampered_b64 = base64.b64encode(bytes(raw)).decode("ascii")

        with pytest.raises(InvalidTag):
            decrypt_flow_payload(aes_key, iv, tampered_b64)

    def test_tampered_gcm_tag_raises_invalid_tag(self, flow_simulator) -> None:
        envelope, aes_key, iv = flow_simulator.encrypt_request({"action": "ping"}, aes_key_bytes=32)
        raw = bytearray(base64.b64decode(envelope["encrypted_flow_data"]))
        raw[-1] ^= 0x80
        tampered_b64 = base64.b64encode(bytes(raw)).decode("ascii")

        with pytest.raises(InvalidTag):
            decrypt_flow_payload(aes_key, iv, tampered_b64)

    def test_response_cannot_be_decrypted_with_unflipped_iv(self) -> None:
        aes_key = os.urandom(32)
        iv = os.urandom(16)
        enc_b64 = encrypt_response({"data": {"status": "active"}}, aes_key, iv)
        ciphertext = base64.b64decode(enc_b64)

        with pytest.raises(InvalidTag):
            AESGCM(aes_key).decrypt(iv, ciphertext, None)


class TestMediaDecryptionAndIntegrity:
    def test_decrypt_flow_media_roundtrip(self, media_simulator) -> None:
        plaintext = b"%PDF-1.4\n% synthetic portfolio demo document\n"
        upload = media_simulator.encrypt_media(plaintext)

        recovered = decrypt_flow_media(
            encryption_key_b64=upload.encryption_metadata["encryption_key"],
            iv_b64=upload.encryption_metadata["iv"],
            hmac_key_b64=upload.encryption_metadata["hmac_key"],
            encrypted_hash_b64=upload.encryption_metadata["encrypted_hash"],
            plaintext_hash_b64=upload.encryption_metadata["plaintext_hash"],
            encrypted_with_hmac=upload.encrypted_with_hmac,
        )
        assert recovered == plaintext

    def test_tampered_ciphertext_fails_encrypted_hash(self, media_simulator) -> None:
        upload = media_simulator.encrypt_media(b"%PDF-1.4\nhello world")
        tampered = bytearray(upload.encrypted_with_hmac)
        tampered[0] ^= 0xFF

        with pytest.raises(ValueError, match="Encrypted media SHA-256 hash mismatch"):
            decrypt_flow_media(
                encryption_key_b64=upload.encryption_metadata["encryption_key"],
                iv_b64=upload.encryption_metadata["iv"],
                hmac_key_b64=upload.encryption_metadata["hmac_key"],
                encrypted_hash_b64=upload.encryption_metadata["encrypted_hash"],
                plaintext_hash_b64=upload.encryption_metadata["plaintext_hash"],
                encrypted_with_hmac=bytes(tampered),
            )

    def test_invalid_hmac_rejected_even_when_encrypted_hash_matches(self, media_simulator) -> None:
        upload = media_simulator.encrypt_media(b"%PDF-1.4\nintegrity test")
        tampered = bytearray(upload.encrypted_with_hmac)
        tampered[-1] ^= 0x01  # flip last byte of 10-byte HMAC tag
        rehashed = base64.b64encode(hashlib.sha256(tampered).digest()).decode("ascii")

        with pytest.raises(ValueError, match="HMAC-SHA256 verification failed"):
            decrypt_flow_media(
                encryption_key_b64=upload.encryption_metadata["encryption_key"],
                iv_b64=upload.encryption_metadata["iv"],
                hmac_key_b64=upload.encryption_metadata["hmac_key"],
                encrypted_hash_b64=rehashed,
                plaintext_hash_b64=upload.encryption_metadata["plaintext_hash"],
                encrypted_with_hmac=bytes(tampered),
            )

    def test_invalid_pkcs7_padding_rejected(self) -> None:
        enc_key = os.urandom(32)
        mac_key = os.urandom(32)
        iv = os.urandom(16)

        # Encrypt a 16-byte block with deliberately invalid PKCS7 padding byte (0x00).
        bad_block = b"A" * 15 + b"\x00"
        encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(bad_block) + encryptor.finalize()
        hmac_tag = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()[:10]
        blob = ciphertext + hmac_tag

        with pytest.raises(ValueError, match="Invalid PKCS7 padding"):
            decrypt_flow_media(
                encryption_key_b64=base64.b64encode(enc_key).decode("ascii"),
                iv_b64=base64.b64encode(iv).decode("ascii"),
                hmac_key_b64=base64.b64encode(mac_key).decode("ascii"),
                encrypted_hash_b64=base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii"),
                plaintext_hash_b64=base64.b64encode(hashlib.sha256(bad_block).digest()).decode(
                    "ascii"
                ),
                encrypted_with_hmac=blob,
            )

    def test_invalid_plaintext_hash_rejected(self, media_simulator) -> None:
        upload = media_simulator.encrypt_media(b"%PDF-1.4\nauthentic payload")
        wrong_plaintext_hash = base64.b64encode(hashlib.sha256(b"different").digest()).decode(
            "ascii"
        )

        with pytest.raises(ValueError, match="plaintext SHA-256 hash mismatch"):
            decrypt_flow_media(
                encryption_key_b64=upload.encryption_metadata["encryption_key"],
                iv_b64=upload.encryption_metadata["iv"],
                hmac_key_b64=upload.encryption_metadata["hmac_key"],
                encrypted_hash_b64=upload.encryption_metadata["encrypted_hash"],
                plaintext_hash_b64=wrong_plaintext_hash,
                encrypted_with_hmac=upload.encrypted_with_hmac,
            )

    def test_decrypt_flow_payload_rejects_non_object_json(self) -> None:
        aes_key = os.urandom(16)
        iv = os.urandom(16)
        enc = AESGCM(aes_key).encrypt(iv, json.dumps([1, 2, 3]).encode("utf-8"), None)
        with pytest.raises(ValueError, match="JSON object"):
            decrypt_flow_payload(aes_key, iv, base64.b64encode(enc).decode("ascii"))


class TestHubSignatureVerification:
    def test_valid_hub_signature_passes(self) -> None:
        raw_body = b'{"action":"ping"}'
        secret = "test-app-secret"
        digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        header = f"sha256={digest}"
        assert verify_hub_signature(raw_body, header, secret) is True
        assert verify_hub_signature(raw_body, header.upper(), secret) is True

    @pytest.mark.parametrize(
        "header",
        [
            None,
            "",
            "invalid",
            "sha1=abcdef",
            "sha256=0000000000000000000000000000000000000000000000000000000000000000",
        ],
    )
    def test_invalid_or_missing_hub_signature_fails(self, header: str | None) -> None:
        assert verify_hub_signature(b'{"action":"ping"}', header, "test-app-secret") is False

    def test_wrong_secret_fails(self) -> None:
        raw_body = b'{"action":"ping"}'
        digest = hmac.new(b"secret-a", raw_body, hashlib.sha256).hexdigest()
        assert verify_hub_signature(raw_body, f"sha256={digest}", "secret-b") is False

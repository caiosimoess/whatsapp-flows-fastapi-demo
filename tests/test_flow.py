"""Unit tests for helpers and integration tests for the WhatsApp Flows FastAPI app."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
from pathlib import Path

import httpx
import pytest

from app.clients import (
    DRIVE_UPLOAD_URL,
    GOOGLE_TOKEN_URL,
    GoogleDriveClient,
    GoogleDriveError,
    PostalCodeClient,
)
from app.config import Settings
from app.flow import TERMINAL_CONTRACT_KEYS, FlowCtx
from app.utils import (
    DEMO_CPF_DIGITS,
    DEMO_CPF_FORMATTED,
    DEMO_PASSWORD,
    clean_cpf,
    detect_safe_extension,
    format_cpf,
    is_valid_cpf,
    normalize_queue,
    screen_path,
)
from main import app

REPO_ROOT = Path(__file__).resolve().parent.parent
FLOW_JSON_PATH = REPO_ROOT / "flow.json"


async def _post_encrypted(client, simulator, payload: dict) -> dict:
    envelope, aes_key, iv = simulator.encrypt_request(payload)
    response = await client.post("/process", json=envelope)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    return simulator.decrypt_response(response.text, aes_key, iv)


def _assert_terminal_contract(
    resp: dict,
    *,
    expected_action: str,
    expected_outcome: str,
    expected_queue: str,
    expected_tax_id: str = "",
) -> None:
    assert resp["screen"] == "completed"
    data = resp["data"]
    assert set(data.keys()) == TERMINAL_CONTRACT_KEYS
    assert data["action"] == expected_action
    assert data["routing_outcome"] == expected_outcome
    assert data["queue"] == expected_queue
    assert isinstance(data["summary"], str) and data["summary"]
    assert data["screen_path"].endswith(" > completed")
    assert data["user_tax_id"] == expected_tax_id


class TestUtils:
    def test_cpf_helpers(self) -> None:
        assert clean_cpf(DEMO_CPF_FORMATTED) == DEMO_CPF_DIGITS
        assert format_cpf(DEMO_CPF_DIGITS) == DEMO_CPF_FORMATTED
        assert is_valid_cpf("52998224725") is True
        assert is_valid_cpf("529.982.247-25") is True
        assert is_valid_cpf("11111111111") is False
        assert is_valid_cpf("12345") is False
        # Synthetic demo CPF does not satisfy mod-11 check digits by design.
        assert is_valid_cpf(DEMO_CPF_FORMATTED) is False

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("SupportAccess", "support_access"),
            ("Priority Support!", "priority_support"),
            ("billing-pix  code", "billing_pix_code"),
            ("Atenção Geral", "atencao_geral"),
            ("", ""),
            (None, ""),
        ],
    )
    def test_normalize_queue(self, raw: str | None, expected: str) -> None:
        assert normalize_queue(raw) == expected

    def test_screen_path_deduplicates_consecutive_entries(self) -> None:
        history = ["welcome_menu", "password_input", "password_input", "member_menu"]
        assert (
            screen_path(history, "completed")
            == "welcome_menu > password_input > password_input > member_menu > completed"
        )
        ctx = FlowCtx(history=["welcome_menu"])
        ctx.visit("password_input").visit("password_input").visit("member_menu")
        assert screen_path(ctx.history) == "welcome_menu > password_input > member_menu"

    def test_detect_safe_extension_prefers_magic_bytes(self) -> None:
        assert detect_safe_extension("evil.exe", content=b"%PDF-1.7\n") == ".pdf"
        assert detect_safe_extension("photo.txt", content=b"\xff\xd8\xff\xe0") == ".jpg"
        assert detect_safe_extension("img.bin", content=b"\x89PNG\r\n\x1a\n") == ".png"
        assert detect_safe_extension("doc.jpeg", mime_type="image/jpeg") == ".jpg"
        assert detect_safe_extension("script.sh", content=b"echo hi") == ".bin"

    def test_flow_ctx_completed_validates_routing_outcome(self) -> None:
        ctx = FlowCtx(history=["welcome_menu"])
        with pytest.raises(ValueError, match="Invalid routing_outcome"):
            ctx.completed(action="bad", routing_outcome="unknown", summary="oops")


class TestApiTransportAndModes:
    async def test_healthcheck(self, asgi_client) -> None:
        resp = await asgi_client.get("/")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["flow_schema_version"] == "7.3"
        assert body["data_api_version"] == "3.0"

    async def test_encrypted_ping_and_init(self, asgi_client, flow_simulator) -> None:
        ping = await _post_encrypted(asgi_client, flow_simulator, {"action": "ping"})
        assert ping == {"data": {"status": "active"}}

        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        assert init["screen"] == "welcome_menu"
        option_ids = [opt["id"] for opt in init["data"]["menu_options"]]
        assert option_ids == ["member_area", "document_intake", "priority_support"]

    async def test_encrypted_tampered_ciphertext_returns_421(
        self, asgi_client, flow_simulator
    ) -> None:
        envelope, _, _ = flow_simulator.encrypt_request({"action": "ping"})
        raw = bytearray(base64.b64decode(envelope["encrypted_flow_data"]))
        raw[0] ^= 0xFF
        envelope["encrypted_flow_data"] = base64.b64encode(bytes(raw)).decode("ascii")

        resp = await asgi_client.post("/process", json=envelope)
        assert resp.status_code == 421

    async def test_plaintext_debug_mode_toggle(self, asgi_client) -> None:
        resp = await asgi_client.post("/process", json={"action": "ping"})
        assert resp.status_code == 200
        assert resp.json() == {"data": {"status": "active"}}

        app.state.settings = Settings(_env_file=None, allow_plaintext_debug=False)
        blocked = await asgi_client.post("/process", json={"action": "ping"})
        assert blocked.status_code == 403

    async def test_missing_envelope_and_action_returns_422(self, asgi_client) -> None:
        resp = await asgi_client.post("/process", json={"foo": "bar"})
        assert resp.status_code == 422

    def test_secure_settings_defaults(self) -> None:
        defaults = Settings(_env_file=None)
        assert defaults.allow_plaintext_debug is False
        assert defaults.cors_allow_origins == []
        assert defaults.max_password_attempts == 2
        assert defaults.google_drive_enabled is False

    async def test_hub_signature_enforcement(self, asgi_client) -> None:
        secret = "meta-demo-secret"
        app.state.settings = Settings(
            _env_file=None,
            allow_plaintext_debug=True,
            meta_app_secret=secret,
        )
        raw_body = json.dumps({"action": "ping"}, separators=(",", ":")).encode("utf-8")

        missing = await asgi_client.post(
            "/process",
            content=raw_body,
            headers={"Content-Type": "application/json"},
        )
        assert missing.status_code == 403

        invalid = await asgi_client.post(
            "/process",
            content=raw_body,
            headers={
                "Content-Type": "application/json",
                "X-Hub-Signature-256": "sha256=" + "0" * 64,
            },
        )
        assert invalid.status_code == 403

        digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        valid = await asgi_client.post(
            "/process",
            content=raw_body,
            headers={
                "Content-Type": "application/json",
                "X-Hub-Signature-256": f"sha256={digest}",
            },
        )
        assert valid.status_code == 200
        assert valid.json() == {"data": {"status": "active"}}


class TestFeatureFlagsAndWelcomeMenu:
    async def test_feature_flags_control_welcome_and_member_menus(
        self, asgi_client, flow_simulator
    ) -> None:
        app.state.settings = Settings(
            _env_file=None,
            enable_priority_support=False,
            enable_billing_option=False,
            enable_cancellation_option=False,
        )

        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        assert [opt["id"] for opt in init["data"]["menu_options"]] == [
            "member_area",
            "document_intake",
        ]

        # Navigate into member_menu and confirm disabled flags are omitted.
        r1 = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "welcome_menu",
                "data": {"menu_choice": "member_area", "ctx": init["data"]["ctx"]},
            },
        )
        r2 = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "cpf_input",
                "data": {"cpf": DEMO_CPF_FORMATTED, "ctx": r1["data"]["ctx"]},
            },
        )
        r3 = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "password_input",
                "data": {"password": DEMO_PASSWORD, "ctx": r2["data"]["ctx"]},
            },
        )
        assert r3["screen"] == "member_menu"
        assert [opt["id"] for opt in r3["data"]["menu_options"]] == [
            "upload_documents",
            "general_inquiry",
        ]

    async def test_priority_support_direct_handoff(self, asgi_client, flow_simulator) -> None:
        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        done = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "welcome_menu",
                "data": {"menu_choice": "priority_support", "ctx": init["data"]["ctx"]},
            },
        )
        _assert_terminal_contract(
            done,
            expected_action="priority_support",
            expected_outcome="human_handoff",
            expected_queue="priority_support",
        )
        assert done["data"]["screen_path"] == "welcome_menu > completed"


class TestMemberLoginJourney:
    async def test_login_happy_path_and_member_menu_outcomes(
        self, asgi_client, flow_simulator
    ) -> None:
        outcomes = [
            ("billing_pix", "billing_pix", "send_payment_code", "billing"),
            ("cancellation", "cancellation", "human_handoff", "retention"),
            ("general_inquiry", "general_inquiry", "human_handoff", "general_support"),
        ]
        for choice, action, routing_outcome, queue in outcomes:
            init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
            cpf_screen = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "welcome_menu",
                    "data": {"menu_choice": "member_area", "ctx": init["data"]["ctx"]},
                },
            )
            assert cpf_screen["screen"] == "cpf_input"

            pw_screen = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "cpf_input",
                    "data": {"cpf": DEMO_CPF_FORMATTED, "ctx": cpf_screen["data"]["ctx"]},
                },
            )
            assert pw_screen["screen"] == "password_input"

            menu = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "password_input",
                    "data": {"password": DEMO_PASSWORD, "ctx": pw_screen["data"]["ctx"]},
                },
            )
            assert menu["screen"] == "member_menu"

            done = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "member_menu",
                    "data": {"menu_choice": choice, "ctx": menu["data"]["ctx"]},
                },
            )
            _assert_terminal_contract(
                done,
                expected_action=action,
                expected_outcome=routing_outcome,
                expected_queue=queue,
                expected_tax_id=DEMO_CPF_DIGITS,
            )
            assert (
                done["data"]["screen_path"]
                == "welcome_menu > cpf_input > password_input > member_menu > completed"
            )

    async def test_cpf_retry_recovery_and_fallback(self, asgi_client, flow_simulator) -> None:
        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        cpf_screen = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "welcome_menu",
                "data": {"menu_choice": "member_area", "ctx": init["data"]["ctx"]},
            },
        )
        retry = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "cpf_input",
                "data": {"cpf": "000.000.000-00", "ctx": cpf_screen["data"]["ctx"]},
            },
        )
        assert retry["screen"] == "cpf_retry"
        assert "not found" in retry["data"]["error_message"].lower()

        # Branch 1: Valid CPF on retry recovers to password_input.
        recovered = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "cpf_retry",
                "data": {"cpf": DEMO_CPF_FORMATTED, "ctx": retry["data"]["ctx"]},
            },
        )
        assert recovered["screen"] == "password_input"

        # Branch 2: Invalid CPF on retry routes to support_access fallback.
        fallback = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "cpf_retry",
                "data": {"cpf": "999.999.999-99", "ctx": retry["data"]["ctx"]},
            },
        )
        _assert_terminal_contract(
            fallback,
            expected_action="login_support",
            expected_outcome="human_handoff",
            expected_queue="support_access",
            expected_tax_id="99999999999",
        )
        assert (
            fallback["data"]["screen_path"]
            == "welcome_menu > cpf_input > cpf_retry > completed"
        )

    async def test_wrong_password_stays_without_duplicate_screen_path(
        self, asgi_client, flow_simulator
    ) -> None:
        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        cpf_screen = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "welcome_menu",
                "data": {"menu_choice": "member_area", "ctx": init["data"]["ctx"]},
            },
        )
        pw_screen = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "cpf_input",
                "data": {"cpf": DEMO_CPF_DIGITS, "ctx": cpf_screen["data"]["ctx"]},
            },
        )
        bad_pw = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "password_input",
                "data": {"password": "wrong", "ctx": pw_screen["data"]["ctx"]},
            },
        )
        assert bad_pw["screen"] == "password_input"
        assert bad_pw["data"]["has_error"] is True
        assert "incorrect password" in bad_pw["data"]["error_message"].lower()

        menu = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "password_input",
                "data": {"password": DEMO_PASSWORD, "ctx": bad_pw["data"]["ctx"]},
            },
        )
        assert menu["screen"] == "member_menu"

        done = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "member_menu",
                "data": {"menu_choice": "general_inquiry", "ctx": menu["data"]["ctx"]},
            },
        )
        assert (
            done["data"]["screen_path"]
            == "welcome_menu > cpf_input > password_input > member_menu > completed"
        )

    async def test_wrong_password_routes_to_support_after_two_attempts(
        self, asgi_client, flow_simulator
    ) -> None:
        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        cpf_screen = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "welcome_menu",
                "data": {"menu_choice": "member_area", "ctx": init["data"]["ctx"]},
            },
        )
        pw_screen = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "cpf_input",
                "data": {"cpf": DEMO_CPF_DIGITS, "ctx": cpf_screen["data"]["ctx"]},
            },
        )
        first_wrong = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "password_input",
                "data": {"password": "wrong-1", "ctx": pw_screen["data"]["ctx"]},
            },
        )
        assert first_wrong["screen"] == "password_input"
        assert first_wrong["data"]["has_error"] is True
        assert json.loads(first_wrong["data"]["ctx"])["pa"] == 1

        second_wrong = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "password_input",
                "data": {"password": "wrong-2", "ctx": first_wrong["data"]["ctx"]},
            },
        )
        _assert_terminal_contract(
            second_wrong,
            expected_action="login_support",
            expected_outcome="human_handoff",
            expected_queue="support_access",
            expected_tax_id=DEMO_CPF_DIGITS,
        )
        assert (
            second_wrong["data"]["screen_path"]
            == "welcome_menu > cpf_input > password_input > completed"
        )

    async def test_forgot_password_recovery_and_failure_fallback(
        self, asgi_client, flow_simulator
    ) -> None:
        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        cpf_screen = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "welcome_menu",
                "data": {"menu_choice": "member_area", "ctx": init["data"]["ctx"]},
            },
        )
        pw_screen = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "cpf_input",
                "data": {"cpf": DEMO_CPF_DIGITS, "ctx": cpf_screen["data"]["ctx"]},
            },
        )
        forgot = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "password_input",
                "data": {"acao_senha": "forgot_password", "ctx": pw_screen["data"]["ctx"]},
            },
        )
        assert forgot["screen"] == "forgot_password"
        assert "recovery email" in forgot["data"]["recovery_notice"].lower()
        assert "tutorial" in forgot["data"]["recovery_notice"].lower()

        # Success on password_reset_input after local navigate from forgot_password.
        menu = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "password_reset_input",
                "data": {"password": DEMO_PASSWORD, "ctx": forgot["data"]["ctx"]},
            },
        )
        assert menu["screen"] == "member_menu"

        # Failure on password_reset_input falls back to support_access.
        fallback = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "password_reset_input",
                "data": {"password": "nope", "ctx": forgot["data"]["ctx"]},
            },
        )
        _assert_terminal_contract(
            fallback,
            expected_action="login_support",
            expected_outcome="human_handoff",
            expected_queue="support_access",
            expected_tax_id=DEMO_CPF_DIGITS,
        )
        assert (
            fallback["data"]["screen_path"]
            == "welcome_menu > cpf_input > password_input > forgot_password > password_reset_input > completed"
        )


class TestIntakeFormAndDocumentUpload:
    async def test_intake_form_validation_and_demo_or_real_cpf(
        self, asgi_client, flow_simulator
    ) -> None:
        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        intake = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "welcome_menu",
                "data": {"menu_choice": "document_intake", "ctx": init["data"]["ctx"]},
            },
        )
        assert intake["screen"] == "intake_form"

        bad_name = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "intake_form",
                "data": {
                    "full_name": "A",
                    "cpf": "52998224725",
                    "postal_code": "01310100",
                    "ctx": intake["data"]["ctx"],
                },
            },
        )
        assert bad_name["screen"] == "intake_form"
        assert bad_name["data"]["error_field"] == "full_name"

        bad_cpf = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "intake_form",
                "data": {
                    "full_name": "Maria Souza",
                    "cpf": "111.111.111-11",
                    "postal_code": "01310100",
                    "ctx": intake["data"]["ctx"],
                },
            },
        )
        assert bad_cpf["screen"] == "intake_form"
        assert bad_cpf["data"]["error_field"] == "cpf"

        bad_postal_format = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "intake_form",
                "data": {
                    "full_name": "Maria Souza",
                    "cpf": "52998224725",
                    "postal_code": "123",
                    "ctx": intake["data"]["ctx"],
                },
            },
        )
        assert bad_postal_format["screen"] == "intake_form"
        assert bad_postal_format["data"]["error_field"] == "postal_code"

        missing_postal = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "intake_form",
                "data": {
                    "full_name": "Maria Souza",
                    "cpf": "52998224725",
                    "postal_code": "99999999",
                    "ctx": intake["data"]["ctx"],
                },
            },
        )
        assert missing_postal["screen"] == "intake_form"
        assert missing_postal["data"]["error_field"] == "postal_code"
        assert "not found" in missing_postal["data"]["error_message"].lower()

        # Both real check-digit CPF and demo CPF succeed.
        for cpf_value in ("529.982.247-25", DEMO_CPF_FORMATTED):
            ok = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "intake_form",
                    "data": {
                        "full_name": "Maria Souza",
                        "cpf": cpf_value,
                        "postal_code": "01310-100",
                        "ctx": intake["data"]["ctx"],
                    },
                },
            )
            assert ok["screen"] == "upload_doc"
            assert ok["data"]["has_error"] is False

    async def test_upload_doc_decrypts_and_stores_two_files(
        self,
        asgi_client,
        flow_simulator,
        media_simulator,
        media_registry,
        storage_client,
    ) -> None:
        pdf_bytes = b"%PDF-1.4\n% demo contract\n"
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"synthetic-image-data"

        pdf_upload = media_simulator.encrypt_media(
            pdf_bytes,
            cdn_url="https://cdn.whatsapp.example.test/media/doc-1",
            file_name="contract.pdf",
            mime_type="application/pdf",
        )
        png_upload = media_simulator.encrypt_media(
            png_bytes,
            cdn_url="https://cdn.whatsapp.example.test/media/doc-2",
            file_name="id_front.png",
            mime_type="image/png",
        )
        media_registry[pdf_upload.cdn_url] = pdf_upload.encrypted_with_hmac
        media_registry[png_upload.cdn_url] = png_upload.encrypted_with_hmac

        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        intake = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "welcome_menu",
                "data": {"menu_choice": "document_intake", "ctx": init["data"]["ctx"]},
            },
        )
        upload_screen = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "intake_form",
                "data": {
                    "full_name": "Maria Souza",
                    "cpf": "529.982.247-25",
                    "postal_code": "01310100",
                    "ctx": intake["data"]["ctx"],
                },
            },
        )
        done = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "upload_doc",
                "data": {
                    "documents": [
                        pdf_upload.to_document_picker_item(),
                        png_upload.to_document_picker_item(),
                    ],
                    "ctx": upload_screen["data"]["ctx"],
                },
            },
        )
        _assert_terminal_contract(
            done,
            expected_action="document_submitted",
            expected_outcome="human_handoff",
            expected_queue="onboarding",
            expected_tax_id="52998224725",
        )
        assert (
            done["data"]["screen_path"]
            == "welcome_menu > intake_form > upload_doc > completed"
        )
        assert len(storage_client.documents) == 2
        assert storage_client.documents[0].content == pdf_bytes
        assert storage_client.documents[0].extension == ".pdf"
        assert storage_client.documents[1].content == png_bytes
        assert storage_client.documents[1].extension == ".png"

    async def test_upload_doc_rejects_tampered_cdn_media(
        self,
        asgi_client,
        flow_simulator,
        media_simulator,
        media_registry,
        storage_client,
        caplog,
    ) -> None:
        upload = media_simulator.encrypt_media(
            b"%PDF-1.4\nsecret",
            cdn_url="https://cdn.whatsapp.example.test/media/tampered",
        )
        corrupted = bytearray(upload.encrypted_with_hmac)
        corrupted[2] ^= 0xFF
        media_registry[upload.cdn_url] = bytes(corrupted)

        with caplog.at_level(logging.WARNING, logger="app.flow"):
            resp = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "upload_doc",
                    "data": {
                        "documents": [upload.to_document_picker_item()],
                        "ctx": json.dumps({"h": ["welcome_menu", "intake_form", "upload_doc"]}),
                    },
                },
            )
        assert resp["screen"] == "upload_doc"
        assert resp["data"]["has_error"] is True
        assert "sha-256" not in resp["data"]["error_message"].lower()
        assert "could not process the uploaded document" in resp["data"]["error_message"].lower()
        assert any("sha-256" in record.message.lower() for record in caplog.records)
        assert storage_client.documents == []
        assert storage_client.fichas == []

    async def test_member_menu_upload_documents_reuses_upload_screen(
        self,
        asgi_client,
        flow_simulator,
        media_simulator,
        media_registry,
        storage_client,
    ) -> None:
        upload = media_simulator.encrypt_media(
            b"%PDF-1.4\nmember-doc",
            cdn_url="https://cdn.whatsapp.example.test/media/member-doc",
            file_name="statement.pdf",
        )
        media_registry[upload.cdn_url] = upload.encrypted_with_hmac

        init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
        s1 = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "welcome_menu",
                "data": {"menu_choice": "member_area", "ctx": init["data"]["ctx"]},
            },
        )
        s2 = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "cpf_input",
                "data": {"cpf": DEMO_CPF_FORMATTED, "ctx": s1["data"]["ctx"]},
            },
        )
        s3 = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "password_input",
                "data": {"password": DEMO_PASSWORD, "ctx": s2["data"]["ctx"]},
            },
        )
        s4 = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "member_menu",
                "data": {"menu_choice": "upload_documents", "ctx": s3["data"]["ctx"]},
            },
        )
        assert s4["screen"] == "upload_doc"

        done = await _post_encrypted(
            asgi_client,
            flow_simulator,
            {
                "action": "data_exchange",
                "screen": "upload_doc",
                "data": {
                    "documents": [upload.to_document_picker_item()],
                    "ctx": s4["data"]["ctx"],
                },
            },
        )
        _assert_terminal_contract(
            done,
            expected_action="document_submitted",
            expected_outcome="human_handoff",
            expected_queue="onboarding",
            expected_tax_id=DEMO_CPF_DIGITS,
        )
        assert len(storage_client.documents) == 1


class TestGoogleDriveIntegration:
    async def test_upload_doc_sends_ficha_and_documents_to_google_drive(
        self,
        asgi_client,
        flow_simulator,
        media_simulator,
        storage_client,
    ) -> None:
        pdf_bytes = b"%PDF-1.4\n% intake contract\n"
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"photo-bytes"
        pdf_upload = media_simulator.encrypt_media(
            pdf_bytes,
            cdn_url="https://cdn.whatsapp.example.test/media/drive-1",
            file_name="contract.pdf",
            mime_type="application/pdf",
        )
        png_upload = media_simulator.encrypt_media(
            png_bytes,
            cdn_url="https://cdn.whatsapp.example.test/media/drive-2",
            file_name="id.png",
            mime_type="image/png",
        )
        cdn_files = {
            pdf_upload.cdn_url: pdf_upload.encrypted_with_hmac,
            png_upload.cdn_url: png_upload.encrypted_with_hmac,
        }

        token_calls = 0
        drive_uploads: list[tuple[str, bytes, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal token_calls
            url = str(request.url)
            if url == "https://postal-lookup.example.test/postal-codes/01310100":
                return httpx.Response(
                    200,
                    json={
                        "city": "Sao Paulo",
                        "state": "SP",
                        "neighborhood": "Bela Vista",
                        "street": "Avenida Paulista",
                    },
                )
            if url in cdn_files:
                return httpx.Response(200, content=cdn_files[url])
            if url == GOOGLE_TOKEN_URL:
                token_calls += 1
                body_text = request.content.decode("utf-8")
                assert "grant_type=refresh_token" in body_text
                assert "client_id=demo-client-id" in body_text
                return httpx.Response(200, json={"access_token": "mock-access-token"})
            if url.startswith(DRIVE_UPLOAD_URL):
                assert request.headers["authorization"] == "Bearer mock-access-token"
                assert "uploadType=multipart" in url
                raw = request.content
                header_part = raw.split(b"\r\n\r\n", 2)[1]
                meta = json.loads(header_part.split(b"\r\n--", 1)[0].decode("utf-8"))
                drive_uploads.append((meta["name"], raw, request.headers["content-type"]))
                assert meta["parents"] == ["folder-123"]
                return httpx.Response(
                    200,
                    json={"id": f"file-{len(drive_uploads)}", "name": meta["name"]},
                )
            return httpx.Response(404)

        mock_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        previous_http = app.state.http_client
        app.state.http_client = mock_http
        app.state.settings = Settings(
            _env_file=None,
            google_client_id="demo-client-id",
            google_client_secret="demo-client-secret",
            google_refresh_token="demo-refresh-token",
            google_drive_folder_id="folder-123",
        )
        try:
            init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
            intake = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "welcome_menu",
                    "data": {"menu_choice": "document_intake", "ctx": init["data"]["ctx"]},
                },
            )
            upload_screen = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "intake_form",
                    "data": {
                        "full_name": "Maria Souza",
                        "cpf": "529.982.247-25",
                        "postal_code": "01310100",
                        "ctx": intake["data"]["ctx"],
                    },
                },
            )
            done = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "upload_doc",
                    "data": {
                        "documents": [
                            pdf_upload.to_document_picker_item(),
                            png_upload.to_document_picker_item(),
                        ],
                        "ctx": upload_screen["data"]["ctx"],
                    },
                },
            )
        finally:
            app.state.http_client = previous_http
            await mock_http.aclose()

        _assert_terminal_contract(
            done,
            expected_action="document_submitted",
            expected_outcome="human_handoff",
            expected_queue="onboarding",
            expected_tax_id="52998224725",
        )
        assert token_calls == 1
        assert len(drive_uploads) == 3

        ficha_name, ficha_raw, ficha_ct = drive_uploads[0]
        assert ficha_name.endswith(" - Ficha Cadastral.txt")
        assert ficha_name.startswith("DOCUMENT INTAKE - 52998224725 - Maria Souza - ")
        assert "multipart/related; boundary=" in ficha_ct
        ficha_decoded = ficha_raw.decode("utf-8")
        assert "\r\n" in ficha_decoded
        assert "DOCUMENT INTAKE - FICHA CADASTRAL" in ficha_decoded
        assert "Nome completo: Maria Souza" in ficha_decoded
        assert "CPF: 52998224725" in ficha_decoded
        assert "CEP: 01310100" in ficha_decoded
        assert "Rua/Avenida: Avenida Paulista" in ficha_decoded
        assert "Bairro: Bela Vista" in ficha_decoded
        assert "Cidade: Sao Paulo" in ficha_decoded
        assert "Estado: SP" in ficha_decoded

        assert drive_uploads[1][0].endswith(" - Documento (1).pdf")
        assert pdf_bytes in drive_uploads[1][1]
        assert drive_uploads[2][0].endswith(" - Documento (2).png")
        assert png_bytes in drive_uploads[2][1]

        assert len(storage_client.documents) == 2
        assert len(storage_client.fichas) == 1

    async def test_upload_doc_handles_google_drive_error_generically(
        self,
        asgi_client,
        flow_simulator,
        media_simulator,
        storage_client,
    ) -> None:
        upload = media_simulator.encrypt_media(
            b"%PDF-1.4\nhello",
            cdn_url="https://cdn.whatsapp.example.test/media/drive-err",
            file_name="doc.pdf",
            mime_type="application/pdf",
        )

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url == upload.cdn_url:
                return httpx.Response(200, content=upload.encrypted_with_hmac)
            if url == GOOGLE_TOKEN_URL:
                return httpx.Response(200, json={"access_token": "tok"})
            if url.startswith(DRIVE_UPLOAD_URL):
                return httpx.Response(500, text="internal secret stack trace")
            return httpx.Response(404)

        mock_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        previous_http = app.state.http_client
        app.state.http_client = mock_http
        app.state.settings = Settings(
            _env_file=None,
            google_client_id="cid",
            google_client_secret="csec",
            google_refresh_token="rtok",
        )
        try:
            resp = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "upload_doc",
                    "data": {
                        "documents": [upload.to_document_picker_item()],
                        "ctx": json.dumps({"h": ["welcome_menu", "intake_form", "upload_doc"]}),
                    },
                },
            )
        finally:
            app.state.http_client = previous_http
            await mock_http.aclose()

        assert resp["screen"] == "upload_doc"
        assert resp["data"]["has_error"] is True
        assert "stack trace" not in resp["data"]["error_message"].lower()
        assert "could not save your documents" in resp["data"]["error_message"].lower()
        assert storage_client.documents == []
        assert storage_client.fichas == []

    async def test_google_drive_client_raises_on_oauth_failure(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"error": "invalid_grant"})

        settings = Settings(
            _env_file=None,
            google_client_id="cid",
            google_client_secret="csec",
            google_refresh_token="bad",
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = GoogleDriveClient(http_client=http_client, settings=settings)
            with pytest.raises(GoogleDriveError, match="401"):
                await client.get_access_token()


class TestViaCepPostalCodeClient:
    @pytest.mark.parametrize(
        "template",
        [
            "https://viacep.com.br/ws/{cep}/json/",
            "https://viacep.com.br/ws/{{cep}}/json/",
            "https://viacep.com.br/ws/{postal_code}/json/",
            "https://viacep.com.br/ws/{{postal_code}}/json/",
        ],
    )
    async def test_viacep_url_templates_and_field_mapping(self, template: str) -> None:
        requested_urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested_urls.append(str(request.url))
            return httpx.Response(
                200,
                json={
                    "cep": "01310-100",
                    "logradouro": "Avenida Paulista",
                    "bairro": "Bela Vista",
                    "localidade": "São Paulo",
                    "uf": "SP",
                },
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = PostalCodeClient(http_client=http_client, base_url=template)
            result = await client.lookup_postal_code("01310-100")

        assert requested_urls == ["https://viacep.com.br/ws/01310100/json/"]
        assert result is not None
        assert result.postal_code == "01310100"
        assert result.city == "São Paulo"
        assert result.state == "SP"
        assert result.neighborhood == "Bela Vista"
        assert result.street == "Avenida Paulista"

    @pytest.mark.parametrize("erro_value", [True, "true", "True"])
    async def test_viacep_http_200_erro_returns_none(self, erro_value: bool | str) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"erro": erro_value})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = PostalCodeClient(
                http_client=http_client,
                base_url="https://viacep.com.br/ws/{cep}/json/",
            )
            assert await client.lookup_postal_code("99999999") is None

    async def test_intake_form_with_viacep_template_success_and_not_found(
        self, asgi_client, flow_simulator
    ) -> None:
        def viacep_handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://viacep.com.br/ws/01310100/json/":
                return httpx.Response(
                    200,
                    json={
                        "cep": "01310-100",
                        "logradouro": "Avenida Paulista",
                        "bairro": "Bela Vista",
                        "localidade": "São Paulo",
                        "uf": "SP",
                    },
                )
            return httpx.Response(200, json={"erro": True})

        viacep_http_client = httpx.AsyncClient(transport=httpx.MockTransport(viacep_handler))
        previous_http_client = app.state.http_client
        app.state.http_client = viacep_http_client
        app.state.settings = Settings(
            _env_file=None,
            postal_code_api_base_url="https://viacep.com.br/ws/{cep}/json/",
        )
        try:
            init = await _post_encrypted(asgi_client, flow_simulator, {"action": "INIT"})
            intake = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "welcome_menu",
                    "data": {"menu_choice": "document_intake", "ctx": init["data"]["ctx"]},
                },
            )
            not_found = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "intake_form",
                    "data": {
                        "full_name": "Maria Souza",
                        "cpf": "529.982.247-25",
                        "postal_code": "99999999",
                        "ctx": intake["data"]["ctx"],
                    },
                },
            )
            assert not_found["screen"] == "intake_form"
            assert not_found["data"]["error_field"] == "postal_code"
            assert "not found" in not_found["data"]["error_message"].lower()

            ok = await _post_encrypted(
                asgi_client,
                flow_simulator,
                {
                    "action": "data_exchange",
                    "screen": "intake_form",
                    "data": {
                        "full_name": "Maria Souza",
                        "cpf": "529.982.247-25",
                        "postal_code": "01310-100",
                        "ctx": intake["data"]["ctx"],
                    },
                },
            )
            assert ok["screen"] == "upload_doc"
            assert json.loads(ok["data"]["ctx"])["a"] == "São Paulo/SP"
        finally:
            app.state.http_client = previous_http_client
            await viacep_http_client.aclose()


class TestFlowSchemaAndRepoHygiene:
    def test_flow_json_structure_and_routing_model(self) -> None:
        flow = json.loads(FLOW_JSON_PATH.read_text(encoding="utf-8"))
        assert flow["version"] == "7.3"
        assert flow["data_api_version"] == "3.0"

        screens = {screen["id"]: screen for screen in flow["screens"]}
        routing = flow["routing_model"]
        assert set(routing.keys()) == set(screens.keys())

        # Ensure routing_model is a valid DAG with no self-loops or unknown targets.
        for src, targets in routing.items():
            assert src not in targets
            for tgt in targets:
                assert tgt in screens

        # Confirm dfs detects zero cycles.
        visiting: set[str] = set()
        visited: set[str] = set()

        def dfs(node: str) -> None:
            visiting.add(node)
            for nxt in routing[node]:
                assert nxt not in visiting, f"Cycle detected involving {nxt}"
                if nxt not in visited:
                    dfs(nxt)
            visiting.remove(node)
            visited.add(node)

        for node in routing:
            if node not in visited:
                dfs(node)

        # cpf_input helper text requirement
        cpf_children = screens["cpf_input"]["layout"]["children"][0]["children"]
        cpf_input = next(c for c in cpf_children if c["type"] == "TextInput")
        assert cpf_input["helper-text"] == "For testing, enter CPF 123.456.789-00."

        # password_input has masked password input and forgot_password action
        pw_children = screens["password_input"]["layout"]["children"][0]["children"]
        pw_input = next(c for c in pw_children if c["type"] == "TextInput")
        assert pw_input["input-type"] == "password"
        forgot_link = next(c for c in pw_children if c["type"] == "EmbeddedLink")
        assert forgot_link["on-click-action"]["name"] == "data_exchange"
        assert forgot_link["on-click-action"]["payload"]["acao_senha"] == "forgot_password"

        # forgot_password navigates locally to password_reset_input
        forgot_footer = next(
            c for c in screens["forgot_password"]["layout"]["children"] if c["type"] == "Footer"
        )
        assert forgot_footer["on-click-action"]["name"] == "navigate"
        assert forgot_footer["on-click-action"]["next"]["name"] == "password_reset_input"

        # upload_doc DocumentPicker configuration
        upload_children = screens["upload_doc"]["layout"]["children"][0]["children"]
        picker = next(c for c in upload_children if c["type"] == "DocumentPicker")
        assert picker["allowed-mime-types"] == ["application/pdf", "image/jpeg", "image/png"]
        assert picker["min-uploaded-documents"] == 1
        assert picker["max-uploaded-documents"] == 2

        # completed terminal screen enforces exact 6-key nfm_reply contract
        completed = screens["completed"]
        assert completed["terminal"] is True
        assert set(completed["data"].keys()) == TERMINAL_CONTRACT_KEYS
        completed_footer = next(
            c for c in completed["layout"]["children"] if c["type"] == "Footer"
        )
        assert completed_footer["on-click-action"]["name"] == "complete"
        assert set(completed_footer["on-click-action"]["payload"].keys()) == TERMINAL_CONTRACT_KEYS

    def test_no_secret_pem_or_env_files_present(self) -> None:
        forbidden = [
            path
            for path in REPO_ROOT.rglob("*")
            if path.is_file()
            and ".venv" not in path.parts
            and ".git" not in path.parts
            and (path.suffix == ".pem" or path.name == ".env")
        ]
        assert forbidden == []

    def test_no_proprietary_client_references_present(self) -> None:
        forbidden_tokens = ("apcd", "b1cloud", "crosp")
        checked_suffixes = {".py", ".md", ".json", ".yml", ".yaml", ".example"}
        matches: list[str] = []
        for path in REPO_ROOT.rglob("*"):
            if (
                not path.is_file()
                or ".venv" in path.parts
                or ".git" in path.parts
                or "__pycache__" in path.parts
                or path.name == "test_flow.py"
            ):
                continue
            if path.suffix in checked_suffixes or path.name == ".env.example":
                text = path.read_text(encoding="utf-8").lower()
                for token in forbidden_tokens:
                    if token in text:
                        matches.append(f"{path.relative_to(REPO_ROOT)}:{token}")
        assert matches == []

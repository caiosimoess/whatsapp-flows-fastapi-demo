"""Stateless WhatsApp Flow state machine, dynamic menus, and terminal builder."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping

from app.clients import (
    InMemoryDocumentStorageClient,
    MediaDownloadClient,
    MediaDownloadError,
    PostalCodeClient,
    PostalCodeServiceError,
)
from app.config import Settings
from app.crypto import decrypt_flow_media
from app.utils import (
    DEMO_CPF_DIGITS,
    DEMO_PASSWORD,
    append_screen,
    clean_cpf,
    clean_postal_code,
    is_valid_cpf,
    is_valid_postal_code,
    normalize_queue,
    screen_path,
)

VALID_ROUTING_OUTCOMES = frozenset(
    {"human_handoff", "send_payment_code", "migrate_flow", "close"}
)
TERMINAL_CONTRACT_KEYS = frozenset(
    {"action", "routing_outcome", "queue", "summary", "screen_path", "user_tax_id"}
)

REQUIRED_ENCRYPTION_METADATA_KEYS = (
    "encryption_key",
    "iv",
    "hmac_key",
    "encrypted_hash",
    "plaintext_hash",
)


@dataclass(slots=True)
class FlowCtx:
    """Stateless flow context round-tripped inside each screen's ``ctx`` token."""

    history: list[str] = field(default_factory=list)
    user_tax_id: str = ""
    full_name: str = ""
    postal_code: str = ""
    address_summary: str = ""

    @classmethod
    def from_payload(
        cls,
        data: Mapping[str, Any] | None,
        current_screen: str | None = None,
    ) -> FlowCtx:
        """Rehydrate context from a request's ``ctx`` token and record ``current_screen``."""
        raw_ctx = (data or {}).get("ctx")
        parsed: dict[str, Any] = {}

        if isinstance(raw_ctx, str) and raw_ctx.strip():
            try:
                loaded = json.loads(raw_ctx)
                if isinstance(loaded, dict):
                    parsed = loaded
            except json.JSONDecodeError:
                parsed = {}
        elif isinstance(raw_ctx, Mapping):
            parsed = dict(raw_ctx)

        raw_history = parsed.get("h") or parsed.get("history")
        history = list(raw_history) if isinstance(raw_history, list) else []

        ctx = cls(
            history=history,
            user_tax_id=clean_cpf(parsed.get("u") or parsed.get("user_tax_id")),
            full_name=str(parsed.get("n") or parsed.get("full_name") or "").strip(),
            postal_code=clean_postal_code(parsed.get("p") or parsed.get("postal_code")),
            address_summary=str(parsed.get("a") or parsed.get("address_summary") or "").strip(),
        )
        if current_screen:
            ctx.visit(current_screen)
        return ctx

    def visit(self, screen: str) -> FlowCtx:
        """Append ``screen`` to history without duplicating consecutive identical screens."""
        self.history = append_screen(self.history, screen)
        return self

    def to_token(self) -> str:
        """Serialize context into a compact JSON string for stateless round-tripping."""
        compact = {
            "h": self.history,
            "u": self.user_tax_id,
            "n": self.full_name,
            "p": self.postal_code,
            "a": self.address_summary,
        }
        return json.dumps(compact, separators=(",", ":"), ensure_ascii=False)

    def completed(
        self,
        *,
        action: str,
        routing_outcome: str,
        queue: str = "",
        summary: str,
    ) -> dict[str, Any]:
        """Build the centralized terminal ``completed`` response with exactly 6 contract keys."""
        if routing_outcome not in VALID_ROUTING_OUTCOMES:
            raise ValueError(f"Invalid routing_outcome: {routing_outcome!r}.")
        clean_action = action.strip()
        clean_summary = summary.strip()
        if not clean_action:
            raise ValueError("Terminal action must be a non-empty string.")
        if not clean_summary:
            raise ValueError("Terminal summary must be a non-empty string.")

        self.visit("completed")
        terminal_data = {
            "action": clean_action,
            "routing_outcome": routing_outcome,
            "queue": normalize_queue(queue),
            "summary": clean_summary,
            "screen_path": screen_path(self.history),
            "user_tax_id": clean_cpf(self.user_tax_id),
        }
        return {"screen": "completed", "data": terminal_data}


def build_welcome_menu_options(settings: Settings) -> list[dict[str, str]]:
    """Build entry menu options dynamically from feature flags."""
    options = [
        {
            "id": "member_area",
            "title": "Member Area",
            "description": "Sign in with your CPF and password",
        },
        {
            "id": "document_intake",
            "title": "Document Intake",
            "description": "Submit your details and upload documents",
        },
    ]
    if settings.enable_priority_support:
        options.append(
            {
                "id": "priority_support",
                "title": "Priority Support",
                "description": "Connect directly with a specialist",
            }
        )
    return options


def build_member_menu_options(settings: Settings) -> list[dict[str, str]]:
    """Build authenticated member menu options dynamically from feature flags."""
    options: list[dict[str, str]] = []
    if settings.enable_billing_option:
        options.append(
            {
                "id": "billing_pix",
                "title": "Billing (Pix Code)",
                "description": "Receive an instant payment code",
            }
        )
    options.append(
        {
            "id": "upload_documents",
            "title": "Upload Documents",
            "description": "Attach PDF or image files securely",
        }
    )
    if settings.enable_cancellation_option:
        options.append(
            {
                "id": "cancellation",
                "title": "Cancellation Request",
                "description": "Talk to our retention team",
            }
        )
    options.append(
        {
            "id": "general_inquiry",
            "title": "General Inquiry",
            "description": "Speak with general member support",
        }
    )
    return options


def _welcome_response(ctx: FlowCtx, settings: Settings) -> dict[str, Any]:
    ctx.visit("welcome_menu")
    return {
        "screen": "welcome_menu",
        "data": {
            "menu_options": build_welcome_menu_options(settings),
            "ctx": ctx.to_token(),
        },
    }


def _member_menu_response(ctx: FlowCtx, settings: Settings) -> dict[str, Any]:
    ctx.visit("member_menu")
    return {
        "screen": "member_menu",
        "data": {
            "menu_options": build_member_menu_options(settings),
            "ctx": ctx.to_token(),
        },
    }


def _intake_form_response(
    ctx: FlowCtx,
    *,
    has_error: bool = False,
    error_message: str = "",
    error_field: str = "",
) -> dict[str, Any]:
    ctx.visit("intake_form")
    return {
        "screen": "intake_form",
        "data": {
            "has_error": has_error,
            "error_message": error_message,
            "error_field": error_field,
            "ctx": ctx.to_token(),
        },
    }


def _upload_doc_response(
    ctx: FlowCtx,
    *,
    has_error: bool = False,
    error_message: str = "",
) -> dict[str, Any]:
    ctx.visit("upload_doc")
    return {
        "screen": "upload_doc",
        "data": {
            "has_error": has_error,
            "error_message": error_message,
            "ctx": ctx.to_token(),
        },
    }


async def _handle_upload_doc(
    data: Mapping[str, Any],
    ctx: FlowCtx,
    media_client: MediaDownloadClient,
    storage_client: InMemoryDocumentStorageClient,
) -> dict[str, Any]:
    documents = data.get("documents")
    if not isinstance(documents, list) or not (1 <= len(documents) <= 2):
        return _upload_doc_response(
            ctx,
            has_error=True,
            error_message="Please upload between 1 and 2 supported documents.",
        )

    stored_names: list[str] = []
    for item in documents:
        if not isinstance(item, Mapping):
            return _upload_doc_response(
                ctx,
                has_error=True,
                error_message="Invalid document payload received.",
            )
        cdn_url = item.get("cdn_url")
        metadata = item.get("encryption_metadata")
        if not isinstance(cdn_url, str) or not isinstance(metadata, Mapping):
            return _upload_doc_response(
                ctx,
                has_error=True,
                error_message="Document entry is missing CDN URL or encryption metadata.",
            )
        if any(not isinstance(metadata.get(k), str) or not metadata.get(k) for k in REQUIRED_ENCRYPTION_METADATA_KEYS):
            return _upload_doc_response(
                ctx,
                has_error=True,
                error_message="Document encryption metadata is incomplete.",
            )

        try:
            encrypted_bytes = await media_client.download_media(cdn_url)
            plaintext = decrypt_flow_media(
                encryption_key_b64=metadata["encryption_key"],
                iv_b64=metadata["iv"],
                hmac_key_b64=metadata["hmac_key"],
                encrypted_hash_b64=metadata["encrypted_hash"],
                plaintext_hash_b64=metadata["plaintext_hash"],
                encrypted_with_hmac=encrypted_bytes,
            )
        except (MediaDownloadError, ValueError) as exc:
            return _upload_doc_response(
                ctx,
                has_error=True,
                error_message=f"Could not verify or decrypt uploaded document: {exc}",
            )

        summary = (
            f"Uploaded {item.get('file_name') or 'document'} "
            f"for {ctx.full_name or ctx.user_tax_id or 'demo user'}."
        )
        stored = await storage_client.store_document(
            file_name=item.get("file_name") if isinstance(item.get("file_name"), str) else None,
            content=plaintext,
            mime_type=item.get("mime_type") if isinstance(item.get("mime_type"), str) else None,
            user_tax_id=ctx.user_tax_id,
            summary=summary,
        )
        stored_names.append(stored.file_name)

    count = len(stored_names)
    files_label = ", ".join(stored_names)
    return ctx.completed(
        action="document_submitted",
        routing_outcome="human_handoff",
        queue="onboarding",
        summary=f"Received and decrypted {count} document(s): {files_label}.",
    )


async def handle_logic(
    payload: Mapping[str, Any],
    *,
    settings: Settings,
    postal_client: PostalCodeClient,
    media_client: MediaDownloadClient,
    storage_client: InMemoryDocumentStorageClient,
) -> dict[str, Any]:
    """Execute the stateless WhatsApp Flows state machine for a decrypted request."""
    action = payload.get("action")

    if action == "ping":
        return {"data": {"status": "active"}}

    if action == "INIT":
        return _welcome_response(FlowCtx(history=["welcome_menu"]), settings)

    if action != "data_exchange":
        raise ValueError(f"Unsupported flow action: {action!r}.")

    screen = str(payload.get("screen", "")).strip()
    data = payload.get("data")
    if not isinstance(data, Mapping):
        data = {}

    ctx = FlowCtx.from_payload(data, current_screen=screen)

    if screen == "welcome_menu":
        choice = str(data.get("menu_choice", "")).strip()
        if choice == "member_area":
            ctx.visit("cpf_input")
            return {"screen": "cpf_input", "data": {"ctx": ctx.to_token()}}
        if choice == "document_intake":
            return _intake_form_response(ctx)
        if choice == "priority_support" and settings.enable_priority_support:
            return ctx.completed(
                action="priority_support",
                routing_outcome="human_handoff",
                queue="priority_support",
                summary="User requested immediate priority support from welcome menu.",
            )
        return _welcome_response(ctx, settings)

    if screen == "cpf_input":
        digits = clean_cpf(data.get("cpf"))
        ctx.user_tax_id = digits
        if digits == DEMO_CPF_DIGITS:
            ctx.visit("password_input")
            return {
                "screen": "password_input",
                "data": {"has_error": False, "error_message": "", "ctx": ctx.to_token()},
            }
        ctx.visit("cpf_retry")
        return {
            "screen": "cpf_retry",
            "data": {
                "error_message": "CPF not found. Please verify your digits and try again.",
                "ctx": ctx.to_token(),
            },
        }

    if screen == "cpf_retry":
        digits = clean_cpf(data.get("cpf"))
        ctx.user_tax_id = digits
        if digits == DEMO_CPF_DIGITS:
            ctx.visit("password_input")
            return {
                "screen": "password_input",
                "data": {"has_error": False, "error_message": "", "ctx": ctx.to_token()},
            }
        return ctx.completed(
            action="login_support",
            routing_outcome="human_handoff",
            queue="support_access",
            summary="Member CPF not found after retry; routing to human access support.",
        )

    if screen == "password_input":
        password_action = str(data.get("acao_senha") or data.get("password_action") or "").strip()
        if password_action == "forgot_password":
            ctx.visit("forgot_password")
            return {
                "screen": "forgot_password",
                "data": {
                    "recovery_notice": (
                        "We have sent a password recovery email to your registered email address. "
                        "Please follow the tutorial in that email before continuing."
                    ),
                    "ctx": ctx.to_token(),
                },
            }
        if str(data.get("password", "")) == DEMO_PASSWORD:
            return _member_menu_response(ctx, settings)
        return {
            "screen": "password_input",
            "data": {
                "has_error": True,
                "error_message": "Incorrect password. Please try again.",
                "ctx": ctx.to_token(),
            },
        }

    if screen == "password_reset_input":
        # forgot_password navigates locally to password_reset_input without a server call.
        if "forgot_password" not in ctx.history:
            ctx.history = append_screen(
                [item for item in ctx.history if item != "password_reset_input"],
                "forgot_password",
            )
            ctx.visit("password_reset_input")

        if str(data.get("password", "")) == DEMO_PASSWORD:
            return _member_menu_response(ctx, settings)
        return ctx.completed(
            action="login_support",
            routing_outcome="human_handoff",
            queue="support_access",
            summary="Password verification failed after recovery flow; routing to human access support.",
        )

    if screen == "member_menu":
        choice = str(data.get("menu_choice", "")).strip()
        if choice == "billing_pix" and settings.enable_billing_option:
            return ctx.completed(
                action="billing_pix",
                routing_outcome="send_payment_code",
                queue="billing",
                summary="Authenticated member requested an instant Pix payment code.",
            )
        if choice == "upload_documents":
            return _upload_doc_response(ctx)
        if choice == "cancellation" and settings.enable_cancellation_option:
            return ctx.completed(
                action="cancellation",
                routing_outcome="human_handoff",
                queue="retention",
                summary="Authenticated member requested membership cancellation.",
            )
        if choice == "general_inquiry":
            return ctx.completed(
                action="general_inquiry",
                routing_outcome="human_handoff",
                queue="general_support",
                summary="Authenticated member requested general support.",
            )
        return _member_menu_response(ctx, settings)

    if screen == "intake_form":
        full_name = str(data.get("full_name", "")).strip()
        cpf_digits = clean_cpf(data.get("cpf"))
        postal_digits = clean_postal_code(data.get("postal_code"))

        if len(full_name) < 3:
            return _intake_form_response(
                ctx,
                has_error=True,
                error_field="full_name",
                error_message="Please enter your full name (at least 3 characters).",
            )
        if cpf_digits != DEMO_CPF_DIGITS and not is_valid_cpf(cpf_digits):
            return _intake_form_response(
                ctx,
                has_error=True,
                error_field="cpf",
                error_message="Please enter a valid CPF (or demo CPF 123.456.789-00).",
            )
        if not is_valid_postal_code(postal_digits):
            return _intake_form_response(
                ctx,
                has_error=True,
                error_field="postal_code",
                error_message="Please enter a valid 8-digit postal code.",
            )

        try:
            lookup = await postal_client.lookup_postal_code(postal_digits)
        except PostalCodeServiceError as exc:
            return _intake_form_response(
                ctx,
                has_error=True,
                error_field="postal_code",
                error_message=str(exc),
            )

        if lookup is None:
            return _intake_form_response(
                ctx,
                has_error=True,
                error_field="postal_code",
                error_message="Postal code not found. Please check and try again.",
            )

        ctx.full_name = full_name
        ctx.user_tax_id = cpf_digits
        ctx.postal_code = postal_digits
        ctx.address_summary = f"{lookup.city}/{lookup.state}"
        return _upload_doc_response(ctx)

    if screen == "upload_doc":
        return await _handle_upload_doc(data, ctx, media_client, storage_client)

    raise ValueError(f"Unsupported flow screen: {screen!r}.")

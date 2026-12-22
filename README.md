# whatsapp-flows-fastapi-demo

> *"Reference implementation demonstrating the Meta WhatsApp Flows encryption protocol, dynamic feature-flagged menus, and offline pytest crypto harness. Production client logic and integrations are omitted."*

A clean, standalone, stateless **Python / FastAPI** backend reference implementation powering **Meta WhatsApp Flows (Schema v7.3 / Data API v3.0)**. This repository contains zero proprietary client references, zero real endpoints, zero real tokens or credentials, and zero `.pem` or `.env` secrets.

---

## Architecture Overview

```text
whatsapp-flows-fastapi-demo/
├── main.py              # FastAPI app, lifespan httpx.AsyncClient, CORS, GET /, POST /process
├── flow.json            # Valid WhatsApp Flows JSON (schema 7.3, Data API 3.0)
├── app/
│   ├── __init__.py
│   ├── config.py        # pydantic-settings BaseSettings & environment feature flags
│   ├── crypto.py        # Full Meta request/response & CDN media crypto spec
│   ├── clients.py       # Decoupled async httpx clients + in-memory document store mock
│   ├── utils.py         # CPF check-digit validator, snake_case queue, screen_path, file safety
│   └── flow.py          # Stateless state machine (FlowCtx, handle_logic, 6-key contract)
├── tests/
│   ├── conftest.py      # Ephemeral in-memory RSA-2048 keys & offline Meta simulators
│   ├── test_crypto.py   # RSA-OAEP, AES-GCM, IV flip, AES-256-CBC + SHA-256/HMAC tests
│   └── test_flow.py     # Unit, ASGITransport integration, flow.json DAG & hygiene tests
├── Dockerfile           # python:3.11-slim, non-root appuser, port 8080
├── .env.example         # Placeholder environment configuration
├── .gitignore
├── .dockerignore
├── pytest.ini
└── requirements.txt
```

### Architecture & Integration Flow

```mermaid
flowchart LR
    U[WhatsApp User] --> M[Meta Flows Platform]
    M -->|"POST /process (encrypted + X-Hub-Signature-256)"| API[FastAPI Backend]
    API --> C["app/crypto.py (HMAC / RSA-OAEP / AES-GCM / AES-CBC)"]
    API --> SM["app/flow.py (Stateless State Machine + FlowCtx)"]
    SM --> CEP["PostalCodeClient (ViaCEP-compatible)"]
    SM --> CDN["MediaDownloadClient (Meta CDN)"]
    SM --> GD["GoogleDriveClient (OAuth2 Multipart Upload)"]
    SM --> MEM["InMemoryDocumentStorageClient (Fallback Store)"]
    API -->|"AES-GCM (flipped IV) response"| M
    M --> U
```

### Request / Response Cryptography Sequence

```mermaid
sequenceDiagram
    participant M as Meta Flows Platform
    participant API as FastAPI (/process)
    participant C as app/crypto.py
    participant SM as app/flow.py

    M->>API: POST /process + X-Hub-Signature-256 + RSA/AES envelope
    opt META_APP_SECRET is configured
        API->>C: verify_hub_signature(raw_body, header, secret)
        C-->>API: constant-time HMAC-SHA256 match (else HTTP 403)
    end
    API->>C: decrypt_aes_key(RSA-OAEP SHA-256)
    API->>C: decrypt_flow_payload(AES-GCM, iv)
    C-->>API: decrypted JSON payload (InvalidTag -> HTTP 421)
    API->>SM: handle_logic(payload, ctx)
    SM-->>API: next screen or 6-key completed payload
    API->>C: encrypt_response(payload, aes_key, flip_iv(iv))
    C-->>API: Base64 AES-GCM ciphertext
    API-->>M: HTTP 200 text/plain
```

### Flow Navigation (`flow.json`)

```text
welcome_menu
├── member_area ───────► cpf_input ──► password_input ──► member_menu
│                           │              │   │  │           ├── billing_pix ─────► completed
│                           ▼              │   │  ▼           ├── upload_documents ─► upload_doc ─► completed
│                       cpf_retry          │   │ forgot_password
│                        ├── valid ────────┘   │  (local nav)  ├── cancellation ────► completed
│                        └── invalid ──────────┼───────────────┘ └── general_inquiry ─► completed
│                                              ├── 2x wrong pw ──► completed (support_access)
│                                              ▼
│                                      password_reset_input
│                                        ├── valid ─────► member_menu
│                                        └── invalid ───► completed (support_access)
├── document_intake ───► intake_form ──► upload_doc ──► completed (onboarding)
└── priority_support ─────────────────────────────────► completed (priority_support)
```

---

## Demo Credentials

The Member Login journey is mocked locally (no external authentication API):

| Field | Value | Notes |
| --- | --- | --- |
| **CPF (Tax ID)** | `123.456.789-00` (`12345678900`) | Synthetic demo CPF; explicitly allow-listed in the login lookup and `intake_form` (while `is_valid_cpf()` enforces real mod-11 check digits). |
| **Password** | `1234a` | Used on both `password_input` and `password_reset_input`. |

- Entering any other CPF on `cpf_input` transitions to `cpf_retry` with a "CPF not found" message. A second invalid CPF completes with `routing_outcome="human_handoff"` and `queue="support_access"`.
- Password comparisons use constant-time `hmac.compare_digest`. Entering an incorrect password on `password_input` keeps the user on `password_input` with an "Incorrect password" message (without duplicating the screen name in `screen_path`) and increments a stateless attempt counter in `FlowCtx`. Reaching `MAX_PASSWORD_ATTEMPTS` (default: `2`) completes with `action="login_support"`, `routing_outcome="human_handoff"`, and `queue="support_access"`.
- Selecting **"Forgot my password"** (`acao_senha="forgot_password"`) transitions to `forgot_password`, which navigates locally to `password_reset_input`.
- On `intake_form`, any real check-digit-valid CPF (e.g., `529.982.247-25`) or the synthetic demo CPF `123.456.789-00` is accepted alongside an 8-digit postal code (e.g., `01310100`).

---

## Cryptography Specification (`app/crypto.py`)

### 1. Request / Response Encryption (Data API v3.0)
- `normalize_pem(pem)` / `load_private_key(pem_raw)`: supports multiline PEM and escaped `\n` strings from environment variables (with optional passphrase).
- `decrypt_aes_key(private_key, encrypted_aes_key_b64)`: **RSA-OAEP** with `MGF1(SHA-256)` and `SHA-256`.
- `decrypt_flow_payload(aes_key, iv, encrypted_flow_data_b64)`: authenticated **AES-GCM** decryption (128/192/256-bit keys). Tampered payloads raise `InvalidTag`, which `POST /process` maps to HTTP `421`.
- `flip_iv(iv)`: bitwise XOR with `0xFF` on every byte.
- `encrypt_response(payload, aes_key, iv)`: compact UTF-8 JSON encrypted with **AES-GCM** using `flip_iv(iv)`, returned as Base64 ASCII (`text/plain`, HTTP `200`).

### 2. CDN Media Decryption & Integrity Verification (`decrypt_flow_media`)
Implements Meta's `encryption_metadata` contract in four strict steps:
1. Verify `SHA-256(encrypted_with_hmac)` matches `encrypted_hash` (`hmac.compare_digest`).
2. Split `ciphertext = encrypted_with_hmac[:-10]` and `received_hmac = encrypted_with_hmac[-10:]`; verify `HMAC-SHA256(hmac_key, iv + ciphertext)[:10]` (`hmac.compare_digest`).
3. Decrypt `ciphertext` using **AES-256-CBC** and remove **PKCS7 (128-bit)** padding.
4. Verify `SHA-256(plaintext)` matches `plaintext_hash` (`hmac.compare_digest`).

Any hash, HMAC, or padding failure raises a clear `ValueError`.

### 3. Webhook Signature Verification (`verify_hub_signature`)
When `META_APP_SECRET` is configured, `POST /process` reads the raw request body before JSON parsing and validates the `X-Hub-Signature-256` header (`sha256=<hex>`) using constant-time HMAC-SHA256 (`hmac.compare_digest`). Missing or invalid signatures are rejected with HTTP `403`.

---

## Google Drive Integration & `Ficha Cadastral.txt`

`app/clients.py` includes an async `GoogleDriveClient` implementing Google Drive v3 OAuth2 refresh-token uploads (`multipart/related`):

1. **Token exchange**: `POST https://oauth2.googleapis.com/token` using `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REFRESH_TOKEN`.
2. **File naming**:
   - Summary file: `DOCUMENT INTAKE - {cpf} - {Name} - {DD-MM-YYYY} - Ficha Cadastral.txt` (`text/plain; charset=utf-8`, CRLF `\r\n` delimited sections separated by `----------------------------------------`).
   - Uploaded documents: `DOCUMENT INTAKE - {cpf} - {Name} - {DD-MM-YYYY} - Documento{ext}` (with ` (1)`, ` (2)` suffixes when multiple files are submitted).
3. **Optional folder**: When `GOOGLE_DRIVE_FOLDER_ID` is set, metadata includes `"parents": [folder_id]`.
4. **Automatic fallback**: When OAuth2 credentials are unset, the flow stores both the decrypted documents and the generated `Ficha Cadastral.txt` in `InMemoryDocumentStorageClient` (`.documents` and `.fichas`).

Errors from CDN media verification, postal-code lookups, or Google Drive uploads are logged server-side and mapped to generic user-facing error messages.

---

## Feature Flags & Environment Variables

Copy `.env.example` to `.env` only if you want local overrides (never commit `.env` or `.pem` files):

| Variable | Default | Purpose |
| --- | --- | --- |
| `ALLOW_PLAINTEXT_DEBUG` | `false` | Allows unencrypted JSON requests with `"action"` on `POST /process` for local debugging. Returns HTTP `403` when `false`. |
| `CORS_ALLOW_ORIGINS` | `[]` | JSON list of allowed CORS origins (closed by default for server-to-server Meta traffic). |
| `FLOW_PRIVATE_KEY` | `""` | RSA private key in PEM format (multiline or escaped `\n`). |
| `FLOW_PRIVATE_KEY_PASSPHRASE` | `""` | Optional passphrase for an encrypted private key. |
| `META_APP_SECRET` | `""` | Optional Meta App Secret enabling `X-Hub-Signature-256` verification on `POST /process`. |
| `MAX_PASSWORD_ATTEMPTS` | `2` | Stateless limit of consecutive wrong password attempts before routing to `support_access`. |
| `ENABLE_PRIORITY_SUPPORT` | `true` | Toggles the `priority_support` option on `welcome_menu`. |
| `ENABLE_BILLING_OPTION` | `true` | Toggles the `billing_pix` option on `member_menu`. |
| `ENABLE_CANCELLATION_OPTION` | `true` | Toggles the `cancellation` option on `member_menu`. |
| `POSTAL_CODE_API_BASE_URL` | `https://postal-lookup.example.test` | Synthetic placeholder base URL for the async postal-code lookup client. |
| `GOOGLE_CLIENT_ID` | `""` | Optional Google OAuth2 client ID for Drive uploads. |
| `GOOGLE_CLIENT_SECRET` | `""` | Optional Google OAuth2 client secret for Drive uploads. |
| `GOOGLE_REFRESH_TOKEN` | `""` | Optional Google OAuth2 refresh token for Drive uploads. |
| `GOOGLE_DRIVE_FOLDER_ID` | `""` | Optional target Google Drive folder ID (`parents`). |

---

## Terminal 6-Key `nfm_reply` Contract

Every terminal exit routes through `FlowCtx.completed(...)`, guaranteeing strictly these six keys on the `completed` screen payload:

```json
{
  "action": "billing_pix",
  "routing_outcome": "send_payment_code",
  "queue": "billing",
  "summary": "Authenticated member requested an instant Pix payment code.",
  "screen_path": "welcome_menu > cpf_input > password_input > member_menu > completed",
  "user_tax_id": "12345678900"
}
```

Valid `routing_outcome` values: `"human_handoff"`, `"send_payment_code"`, `"migrate_flow"`, `"close"`.

---

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
ALLOW_PLAINTEXT_DEBUG=true uvicorn main:app --reload --port 8080
```

Healthcheck:

```bash
curl http://localhost:8080/
```

Local plaintext debug request (requires `ALLOW_PLAINTEXT_DEBUG=true`):

```bash
curl -X POST http://localhost:8080/process \
  -H "Content-Type: application/json" \
  -d '{"action":"INIT"}'
```

---

## Running Tests (100% Offline)

The pytest suite generates ephemeral 2048-bit RSA keys strictly in memory and uses `httpx.ASGITransport` + `httpx.MockTransport`. No network access, `.env`, or `.pem` files are required:

```bash
pytest -v
```

---

## Running with Docker

```bash
docker build -t whatsapp-flows-fastapi-demo .
docker run --rm -p 8080:8080 \
  -e ALLOW_PLAINTEXT_DEBUG=true \
  -e ENABLE_PRIORITY_SUPPORT=true \
  whatsapp-flows-fastapi-demo
```

---

## Deploy to Cloud Run

Deploy the container with secrets injected from **Google Secret Manager** (never bake keys or tokens into images):

```bash
gcloud run deploy whatsapp-flows-fastapi-demo \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars "ALLOW_PLAINTEXT_DEBUG=false,MAX_PASSWORD_ATTEMPTS=2,ENABLE_PRIORITY_SUPPORT=true,ENABLE_BILLING_OPTION=true,ENABLE_CANCELLATION_OPTION=true,POSTAL_CODE_API_BASE_URL=https://viacep.com.br/ws/{cep}/json/" \
  --set-secrets "FLOW_PRIVATE_KEY=flow-private-key:latest,META_APP_SECRET=meta-app-secret:latest,GOOGLE_CLIENT_ID=google-client-id:latest,GOOGLE_CLIENT_SECRET=google-client-secret:latest,GOOGLE_REFRESH_TOKEN=google-refresh-token:latest,GOOGLE_DRIVE_FOLDER_ID=google-drive-folder-id:latest"
```

---

## Continuous Integration

A GitHub Actions workflow (`.github/workflows/ci.yml`) runs the full offline `pytest -v` suite on Python 3.11 and 3.12 on every push and pull request.

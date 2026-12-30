# HeartGuard v2 — Secure Cardiac Risk Assessment Platform

Complete production-oriented rebuild of the HeartGuard prototype using **FastAPI**, **SQLAlchemy 2.0 (PostgreSQL + SQLite WAL fallback)**, a **strict-CSP modern SPA frontend**, and a **pickle-free, HMAC-SHA256 signed pure-NumPy ML ensemble**.

> **Medical Disclaimer:** HeartGuard is an educational risk-estimation tool. It does **not** constitute medical advice, diagnosis, or treatment. Always consult a qualified healthcare professional.

---

## Security Architecture

| Layer | Control |
| --- | --- |
| **Authentication** | Strict login required (zero guest/public bypass). bcrypt (cost 12) with SHA-256 pre-hash (prevents 72-byte truncation). Dummy bcrypt verify on unknown users (prevents timing enumeration). |
| **Sessions** | 256-bit opaque server-side tokens stored **only** as SHA-256 hashes in DB. `HttpOnly`, `SameSite=Lax`, auto `Secure` in production. Session rotation on login and password change; full active-session list & revocation UI. |
| **Brute-Force Defense** | Dual sliding-window rate limits (per IP + per account) with `Retry-After` headers, plus automatic account lockout after repeated failures. |
| **CSRF Protection** | Double-submit cookie + `X-CSRF-Token` header verified in constant time against the session-bound SHA-256 digest in DB on every state-changing endpoint. |
| **Data Encryption at Rest** | Clinical payloads are encrypted with **per-user HKDF-SHA256 derived Fernet keys** (`AES-128-CBC` + `HMAC-SHA256`) and bound to `(user_id, risk_score, model_version)` via an HMAC record MAC. |
| **IDOR & RBAC** | Every assessment endpoint is strictly scoped to the authenticated user (returning `404` on foreign IDs). `/api/v1/admin/*` requires `role == "admin"` and audits every denied attempt. |
| **Tamper-Evident Audit Log** | Every auth, assessment, export, and admin event is appended to a genesis-to-head **HMAC-SHA256 hash chain**. Admins can run live chain integrity verification from the console. |
| **ML Supply-Chain Safety** | Replaces unsafe `.pkl` / `joblib.load()` deserialization with a pure-NumPy canonical **JSON artifact** signed with **HMAC-SHA256** (`models/heartguard_ensemble.sig`). Startup fails closed if tampered. |
| **HTTP & Frontend Hardening** | Strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`), zero inline scripts/styles/handlers, zero `innerHTML` with dynamic data, HSTS in production, `nosniff`, `Permissions-Policy`, `Cache-Control: no-store` on API responses, max request body cap, CSV formula-injection neutralization (CWE-1236). |

---

## Quick Start (Local Development)

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Train & sign the ML ensemble (uses `data/heart.csv`):
   ```bash
   python -m backend.ml.train
   ```
3. Create your administrator account securely (no hardcoded default passwords exist):
   ```bash
   python -m backend.create_admin --username admin --email admin@example.com
   ```
4. Start the server:
   ```bash
   uvicorn backend.main:app --reload --port 8000
   ```
5. Open `http://localhost:8000` (API docs in dev mode: `http://localhost:8000/api/docs`).

---

## Production Deployment

### Option 1: Render (Recommended — Single App + Managed PostgreSQL)

1. Go to [render.com](https://render.com) → **New** → **Blueprint** and connect `nyaswanth012/Heartguard-Clinical-Ai`.
2. Render automatically reads `render.yaml` and creates both `heartguard-db` (PostgreSQL) and `heartguard-clinical-ai` (Docker web service).
3. When prompted for secrets:
   - Generate a `MODEL_SIGNING_KEY` (`python -c "import secrets; print(secrets.token_urlsafe(48))"`), re-sign `models/heartguard_ensemble.sig` locally with that key (`MODEL_SIGNING_KEY=... python -m backend.ml.sign`), commit/push the updated `.sig`, **or** temporarily set `REQUIRE_MODEL_SIGNATURE=false` only while testing.
   - Set `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_EMAIL`, and a strong `BOOTSTRAP_ADMIN_PASSWORD` (10+ chars, upper/lower/digit/symbol).
4. Click **Apply** — Render builds the hardened Docker container, connects PostgreSQL, verifies `/health`, and serves both API and frontend on one HTTPS origin.

### Option 2: Railway (Single App + PostgreSQL Plugin)

1. Go to [railway.app](https://railway.app) → **New Project** → **Deploy from GitHub repo** → `nyaswanth012/Heartguard-Clinical-Ai` (uses `railway.json` + `Dockerfile`).
2. Add a **PostgreSQL** database service and link `DATABASE_URL`.
3. Add environment variables: `ENVIRONMENT=production`, `COOKIE_SECURE=true`, `TRUST_PROXY_HEADERS=true`, `SECRET_KEY`, `FIELD_ENCRYPTION_KEY`, `AUDIT_SIGNING_KEY`, `MODEL_SIGNING_KEY` (matching `models/heartguard_ensemble.sig`), and optional `BOOTSTRAP_ADMIN_*`.
4. Deploy — Railway runs the container and checks `/health`.

### Option 3: Docker Compose (Self-Hosted)

1. Copy `.env.example` to `.env` and populate strong random secrets:
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```
2. Launch PostgreSQL 16 + HeartGuard:
   ```bash
   docker compose up --build -d
   ```
   The app refuses to start in `ENVIRONMENT=production` or `staging` if any required secret is missing or weak.

---

## ML Dataset & Honest Validation

The repository's bundled `data/heart.csv` contains **297 clean clinical records** from the official [UCI Cleveland Heart Disease dataset](https://archive.ics.uci.edu/ml/datasets/heart+disease) (303 raw rows, 6 missing-value rows removed; `cp` shifted `1–4 → 0–3`, `slope` shifted `1–3 → 0–2`, `thal` mapped `{3:1, 6:2, 7:3}`, `target` binarized `>0 → 1`).

Latest 5-fold stratified cross-validation results (pure-NumPy signed ensemble `hg-np-v2-b8ccbc56`):

| Metric | Score |
| --- | --- |
| ROC-AUC | **90.0%** (`0.8997`) |
| Accuracy | **82.5%** (`0.8249`) |
| Precision | **83.5%** (`0.8346`) |
| Recall | **77.4%** (`0.7737`) |
| F1 Score | **80.3%** (`0.8030`) |

To retrain after updating `data/heart.csv`:

1. Ensure columns match `age,sex,cp,trestbps,chol,fbs,restecg,thalach,exang,oldpeak,slope,ca,thal,target`.
2. Run `python -m backend.ml.train`.
3. Restart the server so the newly signed artifact is loaded and verified.

Note: `thalassemia` encoding matches `heart.csv`: `1 = Normal`, `2 = Fixed Defect`, `3 = Reversible Defect`.

---

## Running the Automated Security & Integration Tests

```bash
python -m unittest discover -s tests -v
```

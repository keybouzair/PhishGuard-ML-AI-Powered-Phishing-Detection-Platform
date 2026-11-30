# PhishGuard — AI-Powered Phishing Detection Platform

A full-stack Flask web application and REST API for detecting phishing URLs using a unified scikit-learn ML pipeline, 16 lexical heuristic risk rules, `.eml` email link extraction, QR payload scanning, SQLite persistence, and a Chrome Manifest V3 extension.

- **Live Demo:** https://phishguard-ml-ai-powered-phishing.onrender.com/
- **Repository:** https://github.com/keybouzair/PhishGuard-ML-AI-Powered-Phishing-Detection-Platform

---

## Project Overview

PhishGuard evaluates URLs in real time and returns `Safe` / `Unsafe` verdicts, confidence probabilities, and detailed risk breakdowns via a Jinja2 web dashboard, REST API, and Chrome Manifest V3 extension.

At startup, `InferenceEngine` (`ml/inference_engine.py`) loads `model/phishing_pipeline.joblib` after verifying its SHA-256 digest against `model/MODEL_MANIFEST.json`, falling back gracefully to regex heuristics only if model artifacts are missing.

## Problem Statement

Phishing campaigns distribute deceptive links across web pages, `.eml` email attachments, and QR codes ("quishing"). Users and small security teams need a lightweight platform that can:
1. Score URLs quickly using deterministic lexical ML features and heuristic rules without exposing the server to SSRF.
2. Extract and scan URLs embedded inside `.eml` files and QR-encoded images/PDFs.
3. Track scan history, blocklists, user feedback, and audit logs in one interface.

## Key Features

- **Unified ML URL Classifier (`ml/feature_pipeline.py`, `ml/inference_engine.py`):** Extracts **18 zero-network lexical URL features** shared between training and inference, backed by a `HistGradientBoostingClassifier` pipeline (`94.60%` test accuracy, `0.9871` ROC-AUC).
- **16-Rule Lexical Risk Analyzer (`app.py`):** Explains specific suspicious indicators (IP literals, brand keywords, URL shorteners, `@` manipulation, encoded chars, long subdomains).
- **Email (`.eml`) Intelligence Parser (`services/email_parser.py`):** Parses uploaded `.eml` files (up to 5 MB, recursion-capped), flags urgency phrases, extracts URLs, and scans each URL via `/scan_email`.
- **QR Code Scanner (`services/qr_scanner.py`):** Extracts HTTP(S) URLs from QR images/PDFs via `/scan_qr` *(requires `opencv-python`, `pyzbar`, and `PyMuPDF` installed)*.
- **Optional Enrichment & AI Features:** Threat intelligence lookups (VirusTotal, Google Safe Browsing, URLhaus, PhishTank in `threat_intelligence.py`), optional Playwright + Gemini Vision scanning (`services/visual_analysis.py`), security chat (`/api/chat`), and phishing simulator (`/api/simulate`).
- **Security Hardening:** Server-side Firebase JWT verification (`/google_login`), SSRF private/loopback IP blocking (`core/url_safety.py`), Playwright redirect/subresource route guarding, CSRF protection with `X-CSRFToken`, `ProxyFix`-aware SQLite sliding-window rate limiting (`security.py`), PBKDF2/scrypt password hashing (`database.py`), and SHA-256 model integrity checks.
- **OpenAPI / Swagger Documentation:** Interactive docs at `/api/docs`, `/api/redoc`, and `/api/openapi.json` (when `flask-swagger-ui` is installed).
- **Chrome Extension (Manifest V3):** Popup, context-menu background worker, and content script aligned with `/api/check` on port `5001` (`browser_extension/`).

---

## Technology Stack

- **Backend:** Python 3.10+, Flask 3, Flask-WTF (CSRF), Werkzeug (`ProxyFix`), Gunicorn
- **Machine Learning:** scikit-learn (`HistGradientBoostingClassifier`, `Pipeline`, `StratifiedKFold`, `StratifiedGroupKFold`), pandas, NumPy, joblib
- **Frontend:** Jinja2 HTML templates, Tailwind CSS, vanilla JavaScript, Chrome Extension (Manifest V3)
- **Database & Caching:** SQLite (`sqlite3` with WAL mode & indexes); LRU in-memory cache (`CacheService`) with optional Redis backend
- **Testing & Deployment:** `pytest`, Render (`render.yaml`)

---

## Architecture Diagram

```text
  [ Web UI (Jinja2) ]       [ Chrome Extension (MV3) ]
           │                               │
           └───────────────┬───────────────┘
                           ▼
        ┌─────────────────────────────────────┐
        │   Flask App + ProxyFix (app.py)     │
        │  Auth · CSRF · Rate Limit · CORS    │
        └──────┬───────────────┬──────────────┘
               │               │
               ▼               ▼
   ┌───────────────────┐  ┌─────────────────────────────┐
   │  InferenceEngine  │  │  Domain & Scanning Services │
   │ phishing_pipeline │  │  • email_parser.py          │
   │ .joblib (SHA-256) │  │  • qr_scanner.py            │
   │ + 16 regex rules  │  │  • enrichment_service.py    │
   └─────────┬─────────┘  │  • threat_intelligence.py   │
             │            │  • cache_service.py         │
             │            └──────────────┬──────────────┘
             └─────────────┬─────────────┘
                           ▼
               ┌───────────────────────┐
               │ SQLite (database.py)  │
               │ users · url_checks ·  │
               │ blocklist · feedback  │
               └───────────────────────┘
```

---

## Machine Learning Pipeline

- **Dataset (`dataset/raw_data.csv`):** `253,098` labeled URLs (`129,420` legitimate / `51.13%`, `123,678` phishing / `48.87%`, `0` nulls). Deduplicated to `253,054` unique normalized `http`/`https` URLs (`202,443` train / `50,611` test).
- **Feature Engineering (`ml/feature_pipeline.py`):** 18 purely lexical features (`URL_Length`, `Host_Length`, `Path_Length`, `Query_Length`, `URL_Depth`, `TinyURL`, `Prefix/Suffix`, `No_Of_Dots`, `Subdomain_Count`, `Sensitive_Words`, `Is_HTTPS`, `Suspicious_TLD`, `Has_IP`, `Has_At_Symbol`, `Has_Punycode`, `Digit_Ratio`, `Special_Char_Ratio`, `URL_Entropy`).
- **Model & Leak-Free Evaluation (`train.py`):**
  - `Pipeline([("clf", HistGradientBoostingClassifier(max_iter=250, max_depth=10, learning_rate=0.08, min_samples_leaf=30, l2_regularization=1.0))])`
  - Evaluated with both 5-fold `StratifiedKFold` and 5-fold `StratifiedGroupKFold` (grouped by hostname) on `X_train`.
  - Decision threshold (`0.460`) tuned strictly on out-of-fold training probabilities (`X_train`), then evaluated once on held-out `X_test`.
  - Saved as a single `377 KB` artifact (`model/phishing_pipeline.joblib`) with SHA-256 digest in `model/MODEL_MANIFEST.json`.

### Model Evaluation Results (Verified from `model/training_report.json`)

| Metric | Value |
|---|---|
| **Test Accuracy** (`50,611` held-out URLs) | **94.60%** (`0.9460`) |
| **Test ROC-AUC** | **0.9871** |
| **Test PR-AUC** | **0.9889** |
| **5-Fold Stratified CV ROC-AUC** (Train) | **0.9868** |
| **5-Fold Group-by-Host CV ROC-AUC** (Unseen Domains) | **0.9712** |
| **Phishing Precision / Recall / F1** (Threshold `0.460`) | **0.9666** / **0.9212** / **0.9434** |
| **Legitimate Precision / Recall / F1** | **0.9279** / **0.9696** / **0.9483** |

---

## Installation Instructions

### 1. Clone & set up environment
```bash
git clone https://github.com/keybouzair/PhishGuard-ML-AI-Powered-Phishing-Detection-Platform.git
cd PhishGuard-ML-AI-Powered-Phishing-Detection-Platform
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Configure environment variables
`app.py` requires a `SECRET_KEY` of **at least 32 characters**.
```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
# Paste output into .env as SECRET_KEY=...
```

### 3. Train the model artifact
```bash
python train.py
# Generates model/phishing_pipeline.joblib, training_report.json, feature_importance.json, MODEL_MANIFEST.json
```

### 4. Run tests & start the server
```bash
pytest -v
python app.py
# Server runs on http://0.0.0.0:5001
```

---

## API Documentation

Interactive OpenAPI specs are available at `/api/docs`, `/api/redoc`, and `/api/openapi.json`.

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Liveness probe (`200 OK`) |
| `POST` | `/api/check` (or `/check-url`) | Public (120 req/min) | Predict phishing risk for `{"url": "..."}` |
| `POST` | `/feedback` | Public (10 req/min) | Record user label feedback (`url`, `predicted_label`, `user_label`) |
| `GET` | `/api/blocklist` | Authenticated session | List blocklisted URLs |
| `POST` | `/api/blocklist/add`, `/api/blocklist/remove` | Admin + CSRF | Manage blocklist |
| `GET` / `POST` | `/api/users`, `/api/users/add`, `/api/users/update`, `/api/users/delete` | Admin + CSRF | User CRUD management |
| `GET` | `/api/stats`, `/api/history`, `/api/activity` | Session / Admin | Usage stats, scan history, audit logs |
| `POST` | `/scan_email`, `/scan_qr` | User session | Upload `.eml` or QR image/PDF for URL scanning |
| `POST` | `/api/chat`, `/api/simulate` | User session + CSRF | Security assistant and phishing simulator |

```bash
curl -X POST http://127.0.0.1:5001/api/check \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example-login-verify.xyz"}'
```

---

## Screenshots

| Landing Page | User Dashboard | Admin Dashboard |
|---|---|---|
| `![Landing Page](docs/screenshots/landing.png)` | `![User Dashboard](docs/screenshots/user_dashboard.png)` | `![Admin Dashboard](docs/screenshots/admin_dashboard.png)` |

---

## Deployment Instructions (Render)

Deployment is defined in [render.yaml](./render.yaml):
- **Build Command:** `pip install --upgrade pip && pip install -r requirements.txt && python train.py`
- **Start Command:** `gunicorn -w 1 --threads 4 --preload --timeout 60 -b 0.0.0.0:$PORT app:app`
- **Health Check:** `/health`
- **Required Env Vars:** `SECRET_KEY` (auto-generated in `render.yaml`), `FLASK_ENV=production`, plus optional `FIREBASE_PROJECT_ID`, `ADMIN_EMAILS`, `ALLOWED_ORIGINS`, `GEMINI_API_KEY`.

---

## Future Improvements

- Migrate runtime storage from SQLite to managed PostgreSQL (implementing [data/sql/schema.sql](./data/sql/schema.sql)) with Alembic migrations for persistent multi-worker deployments on Render.
- Add GitHub Actions CI running `pytest` and `flake8` on every push.
- Support optional Redis-backed rate limiting and async Celery enrichment workers with client polling.

---

## License

MIT License — see [LICENSE](./LICENSE).

## Author

**Mohd Uzair** — Computer Science Graduate ([@keybouzair](https://github.com/keybouzair))

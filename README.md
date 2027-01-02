<div align="center">

# QuishTrace (FZ-1)

### Quishing-to-Incident Unified Threat Detection Platform

**Team Binary Ninjas** · GDG DIT × Incursion 2027 · **Track:** Firewall Zero (`FZ-1`)

<br />

[![Live Frontend](https://img.shields.io/badge/Live_Demo-Vercel-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://quish-trace.vercel.app)
[![Live API](https://img.shields.io/badge/API-Render-46E3B7?style=for-the-badge&logo=render&logoColor=black)](https://quishtrace.onrender.com/api/health)
[![Track](https://img.shields.io/badge/Track-FZ--1_Firewall_Zero-0F766E?style=for-the-badge&logo=shield&logoColor=white)](#)
[![Offline Safe](https://img.shields.io/badge/URL_Safety-0_Live_Fetches-10B981?style=for-the-badge&logo=securityscorecard&logoColor=white)](#safety--privacy-by-design)

<br />

QuishTrace unites **local QR-code decoding**, **offline phishing risk scoring**, **authentication-log anomaly detection**, and **cross-channel incident correlation** into one explainable **`3 → 1` incident timeline** — with **zero live malicious URL visits**.

</div>

---

## Tech Stack

<div align="center">

### Frontend & UI
<img src="https://skillicons.dev/icons?i=nextjs,react,ts,tailwind,html,css" alt="Frontend Tech Stack" />

![Next.js](https://img.shields.io/badge/Next.js_16-000000?style=flat-square&logo=nextdotjs&logoColor=white)
![React](https://img.shields.io/badge/React_19-61DAFB?style=flat-square&logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white)
![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS_v4-06B6D4?style=flat-square&logo=tailwindcss&logoColor=white)
![Axios](https://img.shields.io/badge/Axios-5A29E4?style=flat-square&logo=axios&logoColor=white)
![Lucide](https://img.shields.io/badge/Lucide_Icons-F56565?style=flat-square&logo=lucide&logoColor=white)

### Web API & Database
<img src="https://skillicons.dev/icons?i=nodejs,bun,express,prisma,postgres,ts" alt="Backend Tech Stack" />

![Express](https://img.shields.io/badge/Express_5-000000?style=flat-square&logo=express&logoColor=white)
![Prisma](https://img.shields.io/badge/Prisma_6-2D3748?style=flat-square&logo=prisma&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![Zod](https://img.shields.io/badge/Zod_v4-3E67B1?style=flat-square&logo=zod&logoColor=white)
![JWT](https://img.shields.io/badge/JWT_Auth-000000?style=flat-square&logo=jsonwebtokens&logoColor=white)
![bcrypt](https://img.shields.io/badge/bcrypt-338ADD?style=flat-square&logo=letsencrypt&logoColor=white)

### ML, QR & Detection Pipeline
<img src="https://skillicons.dev/icons?i=python,fastapi,opencv,sklearn,docker" alt="ML Tech Stack" />

![Python](https://img.shields.io/badge/Python_3.12+-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)
![OpenCV](https://img.shields.io/badge/OpenCV-5C3EE8?style=flat-square&logo=opencv&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)
![pandas](https://img.shields.io/badge/pandas-150458?style=flat-square&logo=pandas&logoColor=white)
![NumPy](https://img.shields.io/badge/NumPy-013243?style=flat-square&logo=numpy&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)

### Deployment & Security
<img src="https://skillicons.dev/icons?i=vercel,git,github" alt="DevOps Stack" />

![Vercel](https://img.shields.io/badge/Vercel-000000?style=flat-square&logo=vercel&logoColor=white)
![Render](https://img.shields.io/badge/Render-46E3B7?style=flat-square&logo=render&logoColor=black)
![HMAC-SHA256](https://img.shields.io/badge/HMAC--SHA256_Webhooks-0F766E?style=flat-square&logo=keycdn&logoColor=white)
![Helmet](https://img.shields.io/badge/Helmet_&_Rate_Limiting-4F46E5?style=flat-square&logo=securityscorecard&logoColor=white)

</div>

---

## Architecture

```text
.eml Fixtures / Uploads ──► Local MIME + OpenCV QR Decode ──► Offline Redirect Map
                                                                      │
                                                                      ▼
Auth Logs (CSV / JSON) ──► Behavioral Anomaly Detector ◄── Hybrid Phishing Scorer
   (Haversine travel,       (rules + Isolation Forest)      (URL lexical + content cues
    new geo/device,                                          + Hindi/Marathi + UCI ML)
    circular odd hours)                │
                                       ▼
                          Cross-Channel Correlator (user_id, email_ts < login_ts <= 24h)
                                       │
                    FastAPI (:8000) ───┼─── HMAC-SHA256 x-ml-signature
                                       ▼
                   Express 5 + Prisma + PostgreSQL (:5001) ◄──► Next.js Dashboard (:3000)
```

---

## Key Features

- **Landing Page & Analyst Auth (`/` & `/login`):** Product overview with hero illustration, end-to-end flow breakdown, and inline **Log in / Register** access protected by `bcrypt`, JWT, and SHA-256 DB-hashed session revocation.
- **Multi-Vector Ingestion & Local QR Decoding:** Parses `.eml` body URLs, inline images, and attachments using OpenCV multi-variant preprocessing (grayscale, resize, Otsu threshold, quiet-zone padding) and offline mock redirect unshortening.
- **Hybrid Explainable Phishing Scoring:** Combines a trained **UCI Phishing Websites** offline URL-only classifier (`HistGradientBoostingClassifier`), lexical URL indicators (entropy, auth keywords, shorteners, hyphens, query params, risky TLDs), redirect obfuscation, and English + **Hindi/Marathi** content lure cues.
- **Auth-Log Anomaly Detection:** Per-user baseline profiling (resistant to multi-event attack bursts) detecting `impossible_travel` (> 900 km/h), `new_geo_new_device`, and circular-hour `odd_hours`, paired with a supporting `IsolationForest` score.
- **Cross-Channel Incident Correlation:** Joins phishing emails and post-email login anomalies strictly on exact `user_id` + causal window `0 < Δt <= 24h` with precision guards so benign QR emails, phish-without-compromise, and standalone anomalies are **not** falsely merged.
- **Analyst Console & Signed Webhooks:** Python FastAPI pushes idempotent HMAC-SHA256 (`x-ml-signature`) payloads to Express; the Next.js dashboard displays transparent **`ML` vs. `MOCK`** source badges, chronological timelines, interactive remediation checklists, triage notes, and investigation reports.
- **Hardened Web API:** `helmet`, strict CORS allowlist (prod + Vercel previews), tiered `express-rate-limit`, `multer` upload validation, path-traversal protection, `zod` v4 schemas, and SHA-256 content deduplication.

---

## Safety & Privacy by Design

- **0 outbound network calls to suspicious URLs** — QR payloads are decoded locally and unshortened from `data/samples/redirect_map.json`.
- All sample URLs use the reserved **RFC 2606 `.test`** TLD; IPs use **RFC 5737** documentation ranges.
- All user IDs and logs are synthetic (**zero real PII**). See [docs/data-generation.md](docs/data-generation.md) for exact normal-behavior and attack-pattern documentation.
- Detector code under `backend/app/` and `server/src/` **never** reads `data/ground_truth/`. Ground truth is accessed only by tests and `scripts/evaluate_pipeline.py`.

---

## Measured Evaluation Results

### 1. Synthetic Offline Fixture Pipeline (`scripts/evaluate_pipeline.py`)
*(24 synthetic `.eml` QR fixtures, 2,747 auth log events, 30 scenarios. Separate from the UCI benchmark and organizers' common labeled test set.)*

| Stage | Metric | Value | Notes |
|---|---|---:|---|
| **QR Extraction** | Decode / Resolve | **24 / 24** | 100% offline, 0 live fetches |
| **Phishing Email (QuishTrace Hybrid)** | P / R / FPR | **1.0000 / 1.0000 / 0.0000** | `tp=18, fp=0, tn=6, fn=0` |
| **Baseline 1 (plain-text URLs only)** | P / R / FPR | **0.0000 / 0.0000 / 0.0000** | Misses all 18/18 QR-only lures |
| **Auth-Log Anomaly Detection** | P / R / FPR | **0.9643 / 1.0000 / 0.0004** | `tp=27, fp=1, tn=2719, fn=0` (6/6 travel, 15/15 geo+device, 6/6 odd hours) |
| **Incident Correlation (24h window)** | P / R / FPR / Acc | **1.0000 / 1.0000 / 0.0000 / 1.0000** | `tp=12, fp=0, tn=18, fn=0` |
| **Alert Compression** | Chain Alerts → Incidents | **42 → 12 (3.5:1)** | Overall **64 → 28 (−56.2%)** |
| **Latency** | E2E Total | **2.49 s** | Email median **47.2 ms**, log **0.32 ms/event**, corr **0.71 ms** |

*(1 honest FP on normal auth logs: `e001871`, synthetic Chennai → Bengaluru jump in 4.9 min = 3,558 km/h.)*

**Correlation Window Sensitivity:** `6h` R=0.6667 (8/12) · `12h` R=0.6667 (8/12) · **`24h` R=1.0000 (12/12)** · `48h` R=1.0000 (12/12) (all FPR=0.0000).

### 2. Static UCI Phishing Websites Benchmark (`scripts/train_phishing_uci.py`)
*(Held-out 20% split of 11,055 rows; thresholds tuned via 5-fold CV on train split. Full report in [backend/models/uci_metrics.json](backend/models/uci_metrics.json).)*

| Variant | Features | Precision | Recall | FPR | AUC |
|---|---:|---:|---:|---:|---:|
| All 30 UCI features *(not usable offline)* | 30 | 0.9804 | 0.9673 | 0.0154 | 0.9964 |
| `HistGradientBoosting` *(default thr=0.50)* | 8 | 0.6702 | 0.7755 | 0.3038 | **0.8236** |
| `HistGradientBoosting` *(low-FPR thr=0.7057)* | 8 | **0.8673** | 0.2867 | **0.0349** | **0.8236** |

> **Honest limitation:** 22 of 30 UCI features require live HTML/WHOIS/DNS/TLS lookups unavailable offline, so **9,174 / 11,055 (82.99%)** rows share identical 8-feature URL-only tuples with mixed labels. That is why QuishTrace fuses the UCI probability with offline lexical cues, redirect checks, and email content cues.

---

## Local Setup Instructions

### Prerequisites
- **Node.js 20+** or **Bun 1.3+**
- **PostgreSQL 14+** (local instance or Render External Database URL)
- **Python 3.12+** (only required for the ML/FastAPI pipeline)

### 1. Clone & Configure Environment Files
```bash
git clone https://github.com/Tanvi2307/QuishTrace.git
cd QuishTrace

cp server/.env.example server/.env
cp frontend/.env.example frontend/.env.local
```

Update `server/.env` with your local or cloud values:
```env
PORT=5001
NODE_ENV=development
CORS_ORIGIN=http://localhost:3000

DATABASE_URL=postgresql://<DB_USER>:<DB_PASSWORD>@localhost:5432/postgres?schema=quishtrace

ACCESS_TOKEN_SECRET=<STRONG_RANDOM_SECRET>
ACCESS_TOKEN_EXPIRES_IN=2h
ML_WEBHOOK_SECRET=<STRONG_WEBHOOK_SECRET>

USE_MOCK_DETECTION=true
ADMIN_EMAIL=analyst@quishtrace.local
ADMIN_PASSWORD=<YOUR_ADMIN_PASSWORD>
```

> **Note:** For local frontend → local backend testing, update `API_BASE_URL` in `frontend/src/services/api.ts` (it currently points directly to the deployed Render API `https://quishtrace.onrender.com/api`).

### 2. Express + Prisma + PostgreSQL API (`server/`, `:5001`)
```bash
cd server
bun install              # or npm install
bun run prisma:generate
bun run prisma:migrate   # or bun run prisma:push
bun run seed
bun run dev
```

Verify health: `GET http://localhost:5001/api/health`

### 3. Next.js Analyst Dashboard (`frontend/`, `:3000`)
```bash
cd frontend
bun install              # or npm install
bun run dev
```

Open `http://localhost:3000` to view the landing page, register an account, or sign in with your seeded `ADMIN_EMAIL` / `ADMIN_PASSWORD`.

### 4. Python ML & FastAPI Backend (`backend/`, `:8000`)
```bash
# Windows PowerShell (from repo root)
.\.venv\Scripts\uvicorn.exe backend.app.main:app --reload --port 8000

# Reproduce evaluation & tests
.\.venv\Scripts\python.exe scripts/train_phishing_uci.py --arff "data/raw/Training Dataset.arff"
.\.venv\Scripts\python.exe scripts/evaluate_pipeline.py
.\.venv\Scripts\python.exe backend/tests/test_qr_extraction.py
.\.venv\Scripts\python.exe backend/tests/test_pipeline.py
```

Key FastAPI endpoints (interactive docs at `http://localhost:8000/docs`):
- `GET  /health`
- `POST /api/v1/analyze/url` — offline unshorten + explainable phishing verdict
- `POST /api/v1/analyze/email` — analyze `.eml` (raw bytes or JSON `content_text` / `content_b64`)
- `POST /api/v1/analyze/logs` — batch auth-log anomaly detection
- `POST /api/v1/analyze/pipeline` — full end-to-end sample run + latency + compression
- `POST /api/v1/sync/server` — push HMAC-SHA256 signed verdicts, anomalies & incidents to `server/`

### 5. One-Shot Live Demo Sync
With `server/` running and PostgreSQL connected:
```bash
.\.venv\Scripts\python.exe scripts/bootstrap_live_demo.py
```
This logs in with `ADMIN_EMAIL`/`ADMIN_PASSWORD`, imports synthetic emails and auth logs, runs the offline ML pipeline, and pushes signed **`ML`-badged** URL verdicts, auth anomalies, and unified correlated incidents to `server/`.

---

## Cloud Deployment (Render + Vercel)

- **Live Frontend (Vercel):** https://quish-trace.vercel.app *(Root Directory: `frontend`)*
- **Live Express API (Render):** https://quishtrace.onrender.com *(Root Directory: `server`)*
  - Build Command: `bun install && bun run prisma:generate && bun run prisma:deploy`
  - Start Command: `bun run seed && bun run start`
- **ML Service (Render Docker Blueprint):** [render.yaml](render.yaml) + [backend/Dockerfile](backend/Dockerfile)
  - Set identical `ML_WEBHOOK_SECRET` on both `quishtrace-server` and `quishtrace-ml`.
  - Set `NODE_API_URL=https://quishtrace.onrender.com/api` on `quishtrace-ml`.
  - Once ML pushes real signed data, switch `USE_MOCK_DETECTION=false` on `quishtrace-server`.

*(Free-tier note: Open `/api/health` 1–2 minutes before a live demo to wake sleeping Render services.)*

---

## Repository Layout

```text
QuishTrace/
├── backend/              Python ML/QR/log/correlation modules, FastAPI app, Dockerfile, models, tests
├── server/               Express 5 + Prisma 6 + PostgreSQL API & HMAC webhook endpoints
├── frontend/             Next.js 16 + React 19 + TypeScript landing page & analyst dashboard
├── scripts/              Fixture/log generators, UCI training, evaluation, live demo bootstrap
├── data/
│   ├── samples/          Synthetic offline .eml fixtures, redirect_map.json, auth_logs.csv
│   └── ground_truth/     Evaluation-only answer keys (never read by detector code)
├── docs/                 Data generation documentation & limitations
├── render.yaml           Render deployment blueprint
└── PROJECT_DOCUMENTATION.md
```

---

## Datasets & Third-Party Licenses

- **UCI Phishing Websites Dataset** — static benchmark reference (`data/raw/Training Dataset.arff`).
- **Open-source libraries:** Python (PSF), OpenCV (Apache 2.0), scikit-learn (BSD-3), pandas (BSD-3), NumPy (BSD-3), FastAPI (MIT), Uvicorn (BSD-3), Pydantic (MIT), Express (MIT), Prisma (Apache 2.0), Next.js (MIT), React (MIT), Tailwind CSS (MIT).

## Known Limitations

- Synthetic auth logs and clean QR PNGs approximate real post-scan compromises; degraded/rotated real-world captures require further benchmarking.
- Offline mock redirect maps substitute for isolated live sandboxing.
- Static URL benchmarks lag newly registered phishing domains.
- Planned enhancements: organizers' common labeled test-set adapter, Hindi/Marathi `.eml` demo fixtures, analyst feedback retraining loop, and isolated headless landing-page previews.

<div align="center">

<sub>Built by <strong>Team Binary Ninjas</strong> · GDG DIT × Incursion 2027 (FZ-1)</sub>

</div>

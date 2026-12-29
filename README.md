# QuishTrace (FZ-1) — Quishing-to-Incident Unified Threat Detection

**Team Binary Ninjas** · GDG DIT × Incursion 2027 · **Track:** Firewall Zero (`FZ-1`)

QuishTrace unites **local QR-code decoding**, **offline phishing risk scoring**, **authentication-log anomaly detection**, and **cross-channel incident correlation** into one explainable `3 → 1` incident timeline — with **zero live malicious URL visits**.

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

### Key Features
- **Multi-Vector Ingestion & Local QR Decoding:** parses `.eml` body URLs, inline images, and attachments with OpenCV multi-variant preprocessing (grayscale, resize, Otsu threshold, quiet-zone padding) and offline mock redirect unshortening.
- **Hybrid Explainable Phishing Scoring:** combines a trained **UCI Phishing Websites** offline URL-only classifier (`HistGradientBoostingClassifier`), lexical URL indicators (entropy, auth keywords, shorteners, hyphens, query params, risky TLDs), redirect obfuscation, and English + **Hindi/Marathi** content lure cues.
- **Auth-Log Anomaly Detection:** per-user baseline profiling (resistant to multi-event attack bursts) detecting `impossible_travel` (> 900 km/h), `new_geo_new_device`, and circular-hour `odd_hours`, paired with a supporting `IsolationForest` score.
- **Cross-Channel Incident Correlation:** joins phishing emails and post-email login anomalies strictly on exact `user_id` + causal window `0 < Δt <= 24h` with precision guards so benign QR emails, phish-without-compromise, and standalone anomalies are **not** falsely merged.
- **Signed Webhook Integration:** Python FastAPI pushes idempotent HMAC-SHA256 (`x-ml-signature`) payloads to Express; the Next.js analyst dashboard displays **`ML` vs. `MOCK`** source badges, chronological timelines, checklists, analyst notes, and investigation reports.

---

## Safety & Privacy by Design
- **0 outbound network calls to suspicious URLs** — QR payloads are decoded locally and unshortened from `data/samples/redirect_map.json`.
- All sample URLs use the reserved **RFC 2606 `.test`** TLD; IPs use **RFC 5737** documentation ranges.
- All user IDs and logs are synthetic (**zero real PII**). See [docs/data-generation.md](docs/data-generation.md) for exact normal-behavior and attack-pattern documentation.
- Detector code under `backend/app/` **never** reads `data/ground_truth/`. Ground truth is accessed only by tests and `scripts/evaluate_pipeline.py`.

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

## Tech Stack
- **ML & Detection API (`backend/`):** Python 3.12+, FastAPI, Uvicorn, Pydantic v2, OpenCV (`cv2`), scikit-learn, pandas, NumPy, joblib
- **Web API (`server/`):** Express 5, TypeScript, Prisma 6, PostgreSQL, Zod, bcrypt, JWT, HMAC-SHA256 webhooks (`bun` / `node`)
- **Frontend (`frontend/`):** Next.js 16, React 19, TypeScript, Tailwind CSS v4, Axios, Lucide React

---

## Local Setup

### 1. Environment Files
```bash
cp server/.env.example server/.env
cp frontend/.env.example frontend/.env.local
```
Set `DATABASE_URL` (local Postgres or Render External Database URL with `?sslmode=require&schema=quishtrace`), `ACCESS_TOKEN_SECRET`, `ML_WEBHOOK_SECRET`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` in `server/.env`.

### 2. Python ML & FastAPI Backend (`:8000`)
```bash
# Windows PowerShell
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
- `POST /api/v1/analyze/email` — analyze `.eml` (raw bytes or JSON `content_text`/`content_b64`)
- `POST /api/v1/analyze/logs` — batch auth-log anomaly detection
- `POST /api/v1/analyze/pipeline` — full end-to-end sample run + latency + compression
- `POST /api/v1/sync/server` — push HMAC-SHA256 signed verdicts, anomalies & incidents to `server/`

### 3. Express API (`server/`, `:5001`)
```bash
cd server
bun install          # or npm install
bun run prisma:generate
bun run prisma:push
bun run seed
bun run dev
```

### 4. Next.js Analyst Dashboard (`frontend/`, `:3000`)
```bash
cd frontend
bun install          # or npm install
bun run dev
```

### 5. One-Shot Live Demo Sync
With `server/` running and PostgreSQL connected:
```bash
.\.venv\Scripts\python.exe scripts/bootstrap_live_demo.py
```
This logs in with `ADMIN_EMAIL`/`ADMIN_PASSWORD`, imports the synthetic emails and auth logs, runs the offline ML pipeline, and pushes signed **`ML`-badged** URL verdicts, auth anomalies, and unified correlated incidents to `server/`.

---

## Cloud Deployment (Render + Vercel)
1. **Render Blueprint (`render.yaml`):** provisions `quishtrace-db` (PostgreSQL), `quishtrace-server` (Express + Prisma), and `quishtrace-ml` (FastAPI via `backend/Dockerfile`).
2. Set matching `ML_WEBHOOK_SECRET` on both `quishtrace-server` and `quishtrace-ml`, and set `ADMIN_PASSWORD` on `quishtrace-server`.
3. Deploy `frontend/` to Vercel with `NEXT_PUBLIC_API_URL=https://<quishtrace-server>.onrender.com/api`, then update `CORS_ORIGIN` / `CORS_ORIGINS` on both backend services.
4. *(Free-tier note)* Open `/health` 1–2 minutes before a live demo to wake sleeping services.

---

## Repository Layout
```text
backend/        Python ML/QR/log/correlation modules, FastAPI app, Dockerfile, models, tests
server/         Express 5 + Prisma + PostgreSQL API & HMAC webhook endpoints
frontend/       Next.js 16 analyst dashboard UI
scripts/        Fixture/log generators, UCI training, evaluation, live demo bootstrap
data/samples/   Synthetic offline .eml fixtures, redirect_map.json, auth_logs.csv
data/ground_truth/  Evaluation-only answer keys (never read by detector code)
docs/           Data generation documentation & limitations
```

## Datasets & Third-Party Licenses
- **UCI Phishing Websites Dataset** — static benchmark reference (`data/raw/Training Dataset.arff`).
- **Open-source libraries:** Python (PSF), OpenCV (Apache 2.0), scikit-learn (BSD-3), pandas (BSD-3), NumPy (BSD-3), FastAPI (MIT), Uvicorn (BSD-3), Pydantic (MIT), Express (MIT), Prisma (Apache 2.0), Next.js (MIT), React (MIT), Tailwind CSS (MIT).

## Known Limitations
- Synthetic auth logs and clean QR PNGs approximate real post-scan compromises; degraded/rotated real-world captures require further benchmarking.
- Offline mock redirect maps substitute for isolated live sandboxing.
- Static URL benchmarks lag newly registered phishing domains.
- Planned enhancements: organizers' common labeled test-set adapter, Hindi/Marathi `.eml` demo fixtures, analyst feedback retraining loop, and isolated headless landing-page previews.

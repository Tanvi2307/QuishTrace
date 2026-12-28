# QuishTrace (FZ-1) — Project Documentation

## 1. Architecture Overview

QuishTrace (FZ-1) follows a clear separation between the **PERN + Prisma + TypeScript** platform (frontend, backend APIs, PostgreSQL database, security controls) and the **Python ML/QR modules** owned separately by the ML team.

```
[ Next.js + React + TS Dashboard (frontend/) ]
                    |
                    | REST JSON + JWT Bearer Auth
                    v
[ Express 5 + TS API Server (server/) ]
   |-- Auth & Security: bcrypt, JWT + DB SHA-256 hash, Helmet, CORS, rate-limit
   |-- File Parsing: structural .eml parser & CSV parser (no live URL fetching)
   |-- Detection Adapter: explicit MOCK placeholder boundary
   |-- ML Webhooks: HMAC-SHA256 (x-ml-signature) with crypto.timingSafeEqual
                    |
                    | Prisma ORM
                    v
         [ PostgreSQL Database ]

[ Separate Python ML Workspace (backend/) — untouched in this phase ]
```

## 2. Folder Structure

```text
QuishTrace/
├── server/                       # Express 5 + Prisma 6 + TypeScript API
│   ├── prisma/
│   │   ├── schema.prisma         # PostgreSQL data model
│   │   └── seed.ts               # Seeds initial analyst account
│   ├── prisma.config.ts
│   ├── package.json
│   ├── tsconfig.json
│   ├── .env.example
│   └── src/
│       ├── config/               # db.ts, env.ts
│       ├── controllers/          # auth, email, authLog, incident, integration
│       ├── middlewares/          # jwt, rateLimit, error, upload (multer)
│       ├── routes/               # Express route modules
│       ├── schemas/              # TypeScript request/payload interfaces
│       ├── services/             # Business logic + detectionAdapter.ts
│       ├── utils/                # hash.ts, webhookSignature.ts, emlParser.ts, csvParser.ts
│       ├── validators/           # Zod v4 input validation schemas
│       ├── app.ts                # Express app factory & middleware chain
│       └── server.ts             # DB connect + HTTP server startup
├── frontend/                     # Next.js (App Router) + React 19 + TS UI
│   ├── src/
│   │   ├── app/
│   │   │   ├── login/page.tsx
│   │   │   ├── dashboard/page.tsx
│   │   │   ├── emails/page.tsx
│   │   │   ├── emails/[id]/page.tsx
│   │   │   ├── auth-logs/page.tsx
│   │   │   ├── incidents/page.tsx
│   │   │   ├── incidents/[id]/page.tsx
│   │   │   └── integrations/page.tsx
│   │   ├── components/           # AppShell, AuthGuard, StatCard, StatusBadge
│   │   ├── context/              # AuthContext.tsx
│   │   ├── services/             # api.ts (Axios client + JWT interceptors)
│   │   └── types/                # Shared TypeScript interfaces
│   ├── package.json
│   └── .env.example
├── backend/                      # Teammates' Python ML/QR workspace (untouched)
├── data/
│   ├── samples/                  # Detector-visible synthetic data (.eml, auth_logs.csv)
│   └── ground_truth/             # Evaluation answer key (NEVER read by app code)
├── docs/
│   └── data-generation.md
├── scripts/                      # Teammates' Python data generators (untouched)
├── README.md
└── PROJECT_DOCUMENTATION.md
```

## 3. Security Controls Implemented

- **Password hashing:** `bcrypt` (cost factor 12).
- **JWT authentication:** Signed with `ACCESS_TOKEN_SECRET`; raw token is never persisted — only its SHA-256 hash (`crypto.createHash('sha256')`) is stored in `AnalystUser.accessToken`, enabling instant server-side logout/revocation.
- **Rate limiting:** `express-rate-limit` with tiered windows (`loginRateLimiter`, `apiRateLimiter`, `uploadRateLimiter`, `webhookRateLimiter`).
- **ML webhook authentication:** HMAC-SHA256 signature verification (`x-ml-signature`) over exact raw request bytes using `crypto.timingSafeEqual` to prevent timing attacks.
- **Evidence integrity & dedup:** Uploaded `.eml` files and attachments are hashed with SHA-256 (`contentHash`).
- **Safe file handling:** `multer` memory storage, strict extension allowlists (`.eml`, `.csv`, `.json`), size limits, path traversal checks when serving attachments, and `X-Content-Type-Options: nosniff`.
- **HTTP hardening & validation:** `helmet`, strict CORS origin allowlist, and `zod` input validation on all bodies with centralized error handling.

## 4. Database Schema & Relationships

| Model | Purpose | Key Relations / Constraints |
|---|---|---|
| `AnalystUser` | Authenticated SOC analyst/admin accounts | Unique `email`, `username`, hashed `accessToken` |
| `EmailEvidence` | Parsed `.eml` metadata, text body, plain-text URLs | Unique `emailCode`, `contentHash`; has many `EmailAttachment`, `UrlEvidence`, `IncidentSignal` |
| `EmailAttachment` | Inline or attached files and QR payload slot | Belongs to `EmailEvidence`; `qrSource` (`NONE` / `MOCK` / `ML`) |
| `UrlEvidence` | Captured or ML-evaluated URLs & redirect chains | Optional FK to `EmailEvidence`; `source` (`MOCK` / `ML`) |
| `AuthLog` | Authentication events (city, IP, device, timestamp) | Unique `eventId`; indexed by `[userId, timestampUtc]`, `isFlagged` |
| `Incident` | Unified incident record with severity, status, notes | Unique `incidentCode`; has many `IncidentSignal`, `RecommendedAction`, `InvestigationReport` |
| `IncidentSignal` | Ordered timeline entries linking emails, URLs, logs | FK to `Incident` and optional FKs to evidence rows |
| `RecommendedAction` | Analyst remediation checklist items | Belongs to `Incident`; completion tracking |
| `InvestigationReport` | Point-in-time investigation summary snapshots | Belongs to `Incident`; retains `source` flag |
| `MlWebhookEvent` | Audit trail of signed ML webhook deliveries | Unique `eventId`, `signatureValid`, JSON `payload` |

## 5. Backend API Endpoints

### Auth (`/api/auth`)
- `POST /api/auth/register` — Register analyst account (rate-limited)
- `POST /api/auth/login` — Authenticate and issue JWT (rate-limited)
- `GET /api/auth/me` — Current analyst profile (JWT)
- `POST /api/auth/logout` — Revoke active session in DB (JWT)

### Emails & Evidence (`/api/emails`, JWT required)
- `GET /api/emails` — Paginated, searchable email list
- `GET /api/emails/:id` — Detailed headers, body, attachments, URLs, linked incidents
- `GET /api/emails/:id/attachments/:attachmentId` — Safely stream stored attachment
- `POST /api/emails/upload` — Upload and parse `.eml` (multipart field: `file`)
- `POST /api/emails/import-sample` — Import synthetic `.eml` files from `data/samples/emails/`

### Authentication Logs (`/api/auth-logs`, JWT required)
- `GET /api/auth-logs` — Paginated log explorer (filters: `search`, `userId`, `eventType`, `city`, `flaggedOnly`)
- `POST /api/auth-logs/upload` — Upload CSV or JSON logs (multipart field: `file` or JSON body)
- `POST /api/auth-logs/import-sample` — Import `data/samples/auth_logs.csv`

### Incidents & Reports (`/api/incidents`, JWT required)
- `GET /api/incidents` — Filtered incident list (`status`, `severity`, `search`)
- `POST /api/incidents` — Create correlated incident from signal IDs
- `POST /api/incidents/generate-mock` — Create clearly tagged MOCK demonstration incident
- `GET /api/incidents/:id` — Full incident with timeline signals, actions, reports
- `GET /api/incidents/:id/timeline` — Chronological signal timeline
- `PATCH /api/incidents/:id` — Update status, severity, or analyst notes
- `PATCH /api/incidents/:id/actions/:actionId` — Toggle recommended action completion
- `POST /api/incidents/:id/report` — Generate investigation report snapshot

### Dashboard & ML Integrations (`/api`)
- `GET /api/health` — Public API & PostgreSQL connectivity check
- `GET /api/dashboard/summary` — Overview KPIs, severity counts, recent records (JWT)
- `GET /api/integrations/status` — ML hook status matrix & recent webhook deliveries (JWT)
- `POST /api/integrations/ml/url-results` — Submit ML phishing URL / QR verdict (HMAC or JWT)
- `POST /api/integrations/ml/auth-anomalies` — Submit ML auth-log anomaly flags (HMAC or JWT)
- `POST /api/integrations/ml/incidents` — Submit ML correlated incident (HMAC or JWT)

## 6. Future ML Integration Contract

Every detection field explicitly distinguishes `"MOCK"` vs `"ML"`:
- Sign JSON request bodies with HMAC-SHA256 using `ML_WEBHOOK_SECRET` and send the hex digest in `x-ml-signature`.
- ML webhook endpoints are idempotent via `eventId` stored in `MlWebhookEvent`.
- Posting ML results immediately updates the UI with `ML` badges without any frontend code changes.

## 7. Completed vs Pending

### Completed (PERN Phase)
- Full PostgreSQL/Prisma schema, seed script, and Express 5 TypeScript backend.
- Authentication (`bcrypt`, JWT, DB token hash), rate limiting, HMAC-SHA256 webhook security, Helmet, Zod validation, centralized error handling.
- Structural `.eml` parser and CSV auth log parser (no live network requests, no ground truth access).
- Next.js + React + TypeScript + Tailwind CSS dashboard covering Overview, Emails & QR Evidence, Auth Logs, Incidents, Incident Timeline & Reports, and ML Hook Status.

### Pending (ML Team Scope / Next Steps)
- Local PostgreSQL database setup, running `prisma migrate dev`, and seeding credentials.
- Connecting Python QR decoding (`backend/app/modules/qr_extraction/`).
- Connecting phishing URL classification (`phishing_detection/`).
- Connecting authentication-log anomaly detection (`log_anomaly/`).
- Connecting automated incident correlation (`correlation/`).

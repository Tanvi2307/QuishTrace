# QuishTrace (FZ-1)

Unified security incident detection and investigation platform for reviewing phishing emails, QR-related evidence, URL findings, and authentication logs in a single incident timeline.

Note: This repository contains the PERN + Prisma + TypeScript application (`server/` and `frontend/`). The Python ML/QR detection modules in `backend/` are maintained separately by the ML team. Any placeholder detection outputs shown before ML integration are explicitly labeled as mock.

## Main Features
- Analyst authentication with bcrypt password hashing, JWT sessions, DB-backed token hash verification, and rate limiting.
- Suspicious `.eml` file upload, structural MIME parsing, SHA-256 deduplication, attachment tracking, and sample email import.
- Authentication log ingestion (CSV/JSON upload and sample dataset import) with search, filtering, and pagination.
- Unified incidents with chronological event timelines, recommended actions checklists, analyst triage notes, and investigation report generation.
- ML integration webhook endpoints secured with HMAC-SHA256 signature verification (`x-ml-signature`).
- Transparent `Mock` vs `ML` source badges across APIs and the analyst dashboard.

## Tech Stack
- Frontend: Next.js, React, TypeScript, Tailwind CSS, Axios, Lucide React
- Backend: Node.js / Bun, Express 5, TypeScript, Zod, Helmet, Multer, express-rate-limit, bcrypt, jsonwebtoken, crypto
- Database: PostgreSQL, Prisma ORM
- Separate ML Workspace (out of scope here): Python modules under `backend/`

## Setup and Run

### 1. Environment Variables
Copy the example env files and configure your local values:

```
server/.env.example   -> server/.env
frontend/.env.example -> frontend/.env.local
```

Required backend variables in `server/.env`:
- `PORT` (default `5001`)
- `CORS_ORIGIN` (e.g. `http://localhost:3000`)
- `DATABASE_URL` (PostgreSQL connection string)
- `ACCESS_TOKEN_SECRET` (random secret for JWT signing)
- `ML_WEBHOOK_SECRET` (shared secret for HMAC-SHA256 ML webhooks)
- `USE_MOCK_DETECTION` (`true` until ML modules are connected)
- `ADMIN_EMAIL` and `ADMIN_PASSWORD` (used by `bun run seed`)

Required frontend variable in `frontend/.env.local`:
- `NEXT_PUBLIC_API_URL` (e.g. `http://localhost:5001/api`)

### 2. Backend (`server/`)
```
cd server
bun install
bun run prisma:generate
bun run prisma:migrate
bun run seed
bun run dev
```

### 3. Frontend (`frontend/`)
```
cd frontend
bun install
bun run dev
```

Open `http://localhost:3000` in your browser and sign in with your seeded analyst credentials or register a new analyst account.

### 4. Sample Data Safety
All datasets under `data/samples/` are synthetic. Every URL uses the reserved `.test` TLD (RFC 2606), and no live destination URL is ever opened or scanned. Application code never reads `data/ground_truth/`.

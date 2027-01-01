"""QuishTrace FastAPI application entrypoint.

Run from repo root:
  uvicorn backend.app.main:app --reload --port 8000
"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.routes import router
from backend.app.core.config import settings

app = FastAPI(
    title="QuishTrace ML & Correlation Engine (FZ-1)",
    description=(
        "Offline-safe threat detection API uniting local QR decoding, "
        "hybrid phishing scoring, auth-log anomaly detection, and cross-channel incident correlation."
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)

"""Backend configuration driven by environment variables with safe offline defaults."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class Settings:
    model_path: Path = Path(
        os.getenv("QUISH_MODEL_PATH", str(ROOT_DIR / "backend" / "models" / "uci_url_only_model.joblib"))
    )
    redirect_map_path: Path = Path(
        os.getenv("QUISH_REDIRECT_MAP_PATH", str(ROOT_DIR / "data" / "samples" / "redirect_map.json"))
    )
    samples_email_dir: Path = Path(
        os.getenv("QUISH_SAMPLES_EMAIL_DIR", str(ROOT_DIR / "data" / "samples" / "emails"))
    )
    samples_auth_logs: Path = Path(
        os.getenv("QUISH_SAMPLES_AUTH_LOGS", str(ROOT_DIR / "data" / "samples" / "auth_logs.csv"))
    )
    correlation_window_hours: float = float(os.getenv("QUISH_CORRELATION_WINDOW_HOURS", "24.0"))
    node_api_url: str = os.getenv("NODE_API_URL", "http://localhost:5001/api").rstrip("/")
    ml_webhook_secret: str = os.getenv("ML_WEBHOOK_SECRET", "")
    cors_origins: tuple[str, ...] = tuple(
        o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",") if o.strip()
    )


settings = Settings()

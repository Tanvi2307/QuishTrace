"""Pydantic v2 request/response schemas for the FastAPI service."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AnalyzeUrlRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    subject: str = ""
    body: str = ""
    sender: str = ""
    from_qr: bool = False


class AuthLogEvent(BaseModel):
    event_id: str
    timestamp_utc: str
    user_id: str
    event_type: str = "login_success"
    city: str
    country: str
    lat: float
    lon: float
    ip: str
    device_id: str


class AnalyzeLogsRequest(BaseModel):
    events: list[AuthLogEvent] = Field(..., min_length=1, max_length=5000)


class RunSamplePipelineRequest(BaseModel):
    window_hours: float = Field(default=24.0, gt=0, le=168)


class SyncToServerRequest(BaseModel):
    node_api_url: str | None = None
    webhook_secret: str | None = None
    window_hours: float = Field(default=24.0, gt=0, le=168)
    batch_size: int = Field(default=250, ge=1, le=500)
    include_non_flagged_logs: bool = False


class HealthResponse(BaseModel):
    status: str
    offline_only: bool
    model_version: str
    redirect_map_entries: int
    correlation_window_hours: float
    extra: dict[str, Any] = Field(default_factory=dict)

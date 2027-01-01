"""FastAPI endpoints for offline QuishTrace analysis and HMAC-signed sync to the Express server."""
from __future__ import annotations

import base64
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request

from backend.app.core.config import settings
from backend.app.core.pipeline import QuishTracePipeline
from backend.app.core.security import post_signed_webhook
from backend.app.modules.qr_extraction.resolver import resolve
from backend.app.schemas.models import (
    AnalyzeLogsRequest,
    AnalyzeUrlRequest,
    HealthResponse,
    RunSamplePipelineRequest,
    SyncToServerRequest,
)

router = APIRouter()
_pipeline = QuishTracePipeline()


def _sample_email_paths() -> list[Path]:
    return sorted(settings.samples_email_dir.glob("*.eml"))


@router.get("/")
def root() -> dict:
    return {
        "service": "QuishTrace ML & Correlation Engine (FZ-1)",
        "status": "ok",
        "offline_only": True,
        "docs": "/docs",
        "health": "/health",
        "endpoints": [
            "GET  /health",
            "POST /api/v1/analyze/url",
            "POST /api/v1/analyze/email",
            "POST /api/v1/analyze/logs",
            "POST /api/v1/analyze/pipeline",
            "POST /api/v1/sync/server",
        ],
    }


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        offline_only=True,
        model_version=_pipeline.phishing.model_version,
        redirect_map_entries=len(_pipeline.redirect_map),
        correlation_window_hours=_pipeline.correlator.window_hours,
        extra={
            "uci_model_loaded": _pipeline.phishing.model is not None,
            "sample_emails_found": len(_sample_email_paths()),
            "sample_auth_logs_exists": settings.samples_auth_logs.exists(),
        },
    )


@router.post("/api/v1/analyze/url")
def analyze_url(req: AnalyzeUrlRequest) -> dict:
    chain = resolve(req.url, _pipeline.redirect_map)
    verdict = _pipeline.phishing.score_url(
        raw_url=req.url,
        redirect_chain=chain,
        subject=req.subject,
        body=req.body,
        sender=req.sender,
        from_qr=req.from_qr,
    )
    return {
        "success": True,
        "data": verdict.to_dict(),
        "server_webhook_payload": verdict.to_server_payload(),
        "safety": {"offline_only": True, "outbound_url_fetches": 0},
    }


@router.post("/api/v1/analyze/email")
async def analyze_email(request: Request) -> dict:
    """Analyze a .eml payload sent as raw bytes (message/rfc822 or octet-stream) or JSON.

    JSON format: {"filename": "sample.eml", "content_text": "..."} or {"filename": "sample.eml", "content_b64": "..."}.
    """
    ctype = (request.headers.get("content-type") or "").lower()
    filename = request.headers.get("x-filename") or "upload.eml"
    if "application/json" in ctype:
        body = await request.json()
        filename = str(body.get("filename") or filename)
        if body.get("content_b64"):
            content = base64.b64decode(body["content_b64"])
        elif body.get("content_text") is not None:
            content = str(body["content_text"]).encode("utf-8")
        else:
            raise HTTPException(status_code=400, detail="Provide 'content_text' or 'content_b64'.")
    else:
        content = await request.body()

    if not content:
        raise HTTPException(status_code=400, detail="Email payload is empty.")
    result = _pipeline.analyze_eml_bytes(content, filename=filename)
    return {
        "success": True,
        "data": result,
        "safety": {"offline_only": True, "outbound_url_fetches": 0},
    }


@router.post("/api/v1/analyze/logs")
def analyze_logs(req: AnalyzeLogsRequest) -> dict:
    events = [ev.model_dump() for ev in req.events]
    results, elapsed_ms = _pipeline.analyze_auth_events(events)
    flagged = [r for r in results if r.is_flagged]
    return {
        "success": True,
        "data": {
            "total_events": len(results),
            "flagged_count": len(flagged),
            "flagged_events": [r.to_dict() for r in flagged],
            "processing_ms": round(elapsed_ms, 2),
        },
        "server_webhook_payload": {
            "results": [r.to_server_payload() for r in flagged],
        },
    }


@router.post("/api/v1/analyze/pipeline")
def run_sample_pipeline(req: RunSamplePipelineRequest | None = None) -> dict:
    window = req.window_hours if req else settings.correlation_window_hours
    pipe = QuishTracePipeline(window_hours=window)
    email_paths = _sample_email_paths()
    if not email_paths:
        raise HTTPException(status_code=404, detail=f"No .eml fixtures found in {settings.samples_email_dir}")
    out = pipe.run_full_pipeline(
        email_paths=email_paths,
        auth_csv_path=settings.samples_auth_logs if settings.samples_auth_logs.exists() else None,
    )
    # Strip private helper objects before JSON response.
    out.pop("_raw_incidents", None)
    out.pop("_raw_auth_results", None)
    return {"success": True, "data": out}


@router.post("/api/v1/sync/server")
def sync_to_server(req: SyncToServerRequest) -> dict:
    """Run pipeline on sample fixtures and push HMAC-SHA256 signed payloads to Express webhooks."""
    base_url = (req.node_api_url or settings.node_api_url).rstrip("/")
    secret = req.webhook_secret if req.webhook_secret is not None else settings.ml_webhook_secret
    if not secret:
        raise HTTPException(
            status_code=400,
            detail="ML_WEBHOOK_SECRET is required (pass webhook_secret or set env ML_WEBHOOK_SECRET).",
        )

    pipe = QuishTracePipeline(window_hours=req.window_hours)
    out = pipe.run_full_pipeline(
        email_paths=_sample_email_paths(),
        auth_csv_path=settings.samples_auth_logs if settings.samples_auth_logs.exists() else None,
    )
    raw_incidents = out.pop("_raw_incidents")
    raw_auth = out.pop("_raw_auth_results")

    url_sync = []
    email_db_ids_by_code: dict[str, int] = {}
    url_db_ids_by_email: dict[str, list[int]] = {}
    for em in out["emails"]:
        em_code = em["email_id"]
        for idx, u in enumerate(em["url_results"], start=1):
            payload = {
                "eventId": f"quish-url-{em_code}-{idx}",
                "emailCode": em_code,
                "rawUrl": u["raw_url"],
                "finalUrl": u["final_url"],
                "redirectChain": u["redirect_chain"] or [u["raw_url"]],
                "verdict": u["verdict"],
                "confidence": round(u["confidence"], 4),
                "riskReasons": u["risk_reasons"][:12],
                "modelVersion": u["model_version"],
            }
            resp = post_signed_webhook(f"{base_url}/integrations/ml/url-results", payload, secret)
            url_sync.append(resp)
            if resp["ok"]:
                rec = (resp.get("response") or {}).get("data") or {}
                if isinstance(rec.get("id"), int):
                    url_db_ids_by_email.setdefault(em_code, []).append(rec["id"])
                if isinstance(rec.get("emailId"), int):
                    email_db_ids_by_code[em_code] = rec["emailId"]

    auth_items = [
        a.to_server_payload()
        for a in raw_auth
        if req.include_non_flagged_logs or a.is_flagged
    ]
    auth_sync = []
    for batch_idx, i in enumerate(range(0, len(auth_items), req.batch_size), start=1):
        chunk = auth_items[i : i + req.batch_size]
        auth_sync.append(
            post_signed_webhook(
                f"{base_url}/integrations/ml/auth-anomalies",
                {"eventId": f"quish-auth-batch-{batch_idx}", "results": chunk},
                secret,
            )
        )

    incident_sync = []
    for inc in raw_incidents:
        linked_email_ids = (
            [email_db_ids_by_code[inc.email_id]] if inc.email_id in email_db_ids_by_code else []
        )
        linked_url_ids = url_db_ids_by_email.get(inc.email_id, [])
        incident_sync.append(
            post_signed_webhook(
                f"{base_url}/integrations/ml/incidents",
                inc.to_server_payload(
                    email_ids=linked_email_ids,
                    url_ids=linked_url_ids,
                    event_id=f"quish-inc-{inc.email_id}",
                ),
                secret,
            )
        )

    return {
        "success": True,
        "target_server": base_url,
        "summary": {
            "urls_sent": len(url_sync),
            "urls_ok": sum(1 for r in url_sync if r["ok"]),
            "auth_batches_sent": len(auth_sync),
            "auth_batches_ok": sum(1 for r in auth_sync if r["ok"]),
            "incidents_sent": len(incident_sync),
            "incidents_ok": sum(1 for r in incident_sync if r["ok"]),
        },
        "compression": out["compression"],
        "latency_ms": out["latency_ms"],
    }

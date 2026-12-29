"""Unified offline QuishTrace pipeline: Ingest -> QR Decode -> Unshorten -> Score -> Log Anomaly -> Correlate."""
from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any

import pandas as pd

from backend.app.modules.correlation import CorrelatedIncident, IncidentCorrelator, extract_user_id
from backend.app.modules.ingestion.eml_parser import parse_eml
from backend.app.modules.log_anomaly import AuthAnomalyResult, LogAnomalyDetector
from backend.app.modules.phishing_detection import PhishingDetector
from backend.app.modules.qr_extraction.decoder import decode_qr
from backend.app.modules.qr_extraction.resolver import load_redirect_map, resolve

from .config import settings


class QuishTracePipeline:
    """Runs the complete offline detection & correlation pipeline without ever fetching live URLs."""

    def __init__(
        self,
        model_path: str | Path | None = None,
        redirect_map_path: str | Path | None = None,
        window_hours: float | None = None,
    ):
        self.phishing = PhishingDetector(model_path or settings.model_path)
        self.redirect_map = load_redirect_map(redirect_map_path or settings.redirect_map_path)
        self.log_detector = LogAnomalyDetector()
        self.correlator = IncidentCorrelator(
            window_hours=window_hours if window_hours is not None else settings.correlation_window_hours
        )

    def analyze_eml_path(self, eml_path: str | Path) -> dict[str, Any]:
        t0 = time.perf_counter()
        parsed = parse_eml(eml_path)
        qr_payloads: list[str] = []
        for _, img_bytes in parsed.images:
            if not img_bytes:
                continue
            qr_payloads.extend(decode_qr(img_bytes))
        qr_payloads = sorted(set(qr_payloads))
        qr_chains = [resolve(u, self.redirect_map) for u in qr_payloads]

        scored = self.phishing.score_email(
            email_id=parsed.email_id,
            sender=parsed.sender,
            subject=parsed.subject,
            body=parsed.body_text,
            text_urls=parsed.text_urls,
            qr_chains=qr_chains,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            **scored,
            "sender": parsed.sender,
            "recipient": parsed.recipient,
            "user_id": extract_user_id(parsed.recipient),
            "subject": parsed.subject,
            "date": parsed.date,
            "text_urls": parsed.text_urls,
            "qr_payloads": qr_payloads,
            "qr_image_count": len(parsed.images),
            "processing_ms": round(elapsed_ms, 2),
        }

    def analyze_eml_bytes(self, content: bytes, filename: str = "upload.eml") -> dict[str, Any]:
        suffix = Path(filename).suffix or ".eml"
        stem = Path(filename).stem or "upload"
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / f"{stem}{suffix}"
            p.write_bytes(content)
            return self.analyze_eml_path(p)

    def analyze_auth_events(self, events: list[dict[str, Any]]) -> tuple[list[AuthAnomalyResult], float]:
        t0 = time.perf_counter()
        results = self.log_detector.analyze_events(events)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return results, elapsed_ms

    def analyze_auth_csv(self, csv_path: str | Path) -> tuple[list[AuthAnomalyResult], float]:
        t0 = time.perf_counter()
        df = pd.read_csv(csv_path)
        results = self.log_detector.analyze_df(df)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return results, elapsed_ms

    def run_full_pipeline(
        self,
        email_paths: list[str | Path],
        auth_csv_path: str | Path | None = None,
        auth_events: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        t_start = time.perf_counter()

        t_em = time.perf_counter()
        emails = [self.analyze_eml_path(p) for p in email_paths]
        email_ms = (time.perf_counter() - t_em) * 1000.0

        if auth_events is not None:
            auth_results, log_ms = self.analyze_auth_events(auth_events)
        elif auth_csv_path is not None:
            auth_results, log_ms = self.analyze_auth_csv(auth_csv_path)
        else:
            auth_results, log_ms = [], 0.0

        t_corr = time.perf_counter()
        corr = self.correlator.correlate(emails, auth_results)
        corr_ms = (time.perf_counter() - t_corr) * 1000.0
        total_ms = (time.perf_counter() - t_start) * 1000.0

        incidents: list[CorrelatedIncident] = corr["incidents"]
        return {
            "emails": emails,
            "auth_anomalies": [a.to_dict() for a in auth_results if a.is_flagged],
            "total_auth_events": len(auth_results),
            "incidents": [inc.to_dict() for inc in incidents],
            "unmatched_phishing_email_ids": corr["unmatched_phishing_email_ids"],
            "unmatched_auth_anomaly_ids": corr["unmatched_auth_anomaly_ids"],
            "compression": corr["compression"],
            "latency_ms": {
                "email_qr_scoring_total": round(email_ms, 2),
                "email_avg_per_message": round(email_ms / len(emails), 2) if emails else 0.0,
                "log_anomaly_total": round(log_ms, 2),
                "log_avg_per_event": round(log_ms / len(auth_results), 3) if auth_results else 0.0,
                "correlation_total": round(corr_ms, 2),
                "end_to_end_total": round(total_ms, 2),
            },
            "safety": {
                "offline_only": True,
                "outbound_url_fetches": 0,
            },
            "_raw_incidents": incidents,
            "_raw_auth_results": auth_results,
        }

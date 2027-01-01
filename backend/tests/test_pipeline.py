"""Unit and end-to-end integration tests for QuishTrace backend modules & FastAPI routes.

Run from repo root:
  python backend/tests/test_pipeline.py
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from backend.app.api.routes import analyze_url, health, run_sample_pipeline
from backend.app.core.pipeline import QuishTracePipeline
from backend.app.core.security import sign_webhook_body
from backend.app.modules.correlation import extract_user_id
from backend.app.modules.log_anomaly import LogAnomalyDetector, haversine_km
from backend.app.modules.phishing_detection import PhishingDetector, score_email_content
from backend.app.schemas.models import AnalyzeUrlRequest, RunSamplePipelineRequest


def test_webhook_hmac_matches_node_spec():
    secret = "test-secret-123"
    body = '{"eventId":"e1","verdict":"MALICIOUS"}'
    expected = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
    assert sign_webhook_body(body, secret) == expected


def test_extract_user_id():
    assert extract_user_id("u032@corp.test") == "u032"
    assert extract_user_id("Alice <u015@corp.test>") == "u015"
    assert extract_user_id("u007@corp.test, u008@corp.test") == "u007"


def test_haversine_pune_to_frankfurt():
    dist = haversine_km(18.52, 73.86, 50.11, 8.68)
    assert 6500 < dist < 7200, f"Unexpected Pune-Frankfurt distance: {dist}"


def test_hindi_marathi_content_scoring():
    hi_score, hi_reasons = score_email_content(
        "अंतिम चेतावनी: खाता बंद",
        "तुरंत पासवर्ड रीसेट करने के लिए QR कोड स्कैन करें।",
    )
    mr_score, mr_reasons = score_email_content(
        "अंतिम सूचना: खाते बंद",
        "तातडीने ओळख पटवा आणि क्यूआर कोड स्कॅन करा.",
    )
    assert hi_score >= 0.5 and hi_reasons, f"Hindi phishing missed: {hi_score}, {hi_reasons}"
    assert mr_score >= 0.5 and mr_reasons, f"Marathi phishing missed: {mr_score}, {mr_reasons}"


def test_phishing_vs_benign_url_scoring():
    det = PhishingDetector()
    phish = det.score_url(
        "https://sho.rt.test/719176",
        redirect_chain=["https://sho.rt.test/719176", "https://login-portal-u020.test/auth?session=21395"],
        subject="Action required: verify your account to avoid suspension",
        body="Dear user, your account will be suspended today. Scan the QR code below to verify your identity immediately.",
        sender="hr-payroll@corp-notice.test",
        from_qr=True,
    )
    benign = det.score_url(
        "https://campus-events.test/checkin?id=42",
        redirect_chain=["https://campus-events.test/checkin?id=42"],
        subject="Workshop registration confirmed",
        body="Your workshop seat is confirmed. Scan the QR code at the desk to check in.",
        sender="events@campus-events.test",
        from_qr=True,
    )
    assert phish.verdict in ("SUSPICIOUS", "MALICIOUS"), f"Expected phishing verdict, got {phish}"
    assert benign.verdict == "BENIGN", f"Expected benign verdict, got {benign}"


def test_log_anomaly_impossible_travel():
    events = [
        {
            "event_id": f"n{i}",
            "timestamp_utc": f"2026-11-0{i}T08:00:00Z",
            "user_id": "u1",
            "event_type": "login_success",
            "city": "Pune",
            "country": "IN",
            "lat": 18.52,
            "lon": 73.86,
            "ip": "192.0.2.1",
            "device_id": "u1-laptop",
        }
        for i in range(1, 6)
    ]
    events.append(
        {
            "event_id": "a1",
            "timestamp_utc": "2026-11-05T08:40:00Z",
            "user_id": "u1",
            "event_type": "login_success",
            "city": "Frankfurt",
            "country": "DE",
            "lat": 50.11,
            "lon": 8.68,
            "ip": "198.51.100.99",
            "device_id": "u1-laptop",
        }
    )
    results = LogAnomalyDetector(use_isolation_forest=False).analyze_events(events)
    by_id = {r.event_id: r for r in results}
    assert by_id["a1"].is_flagged and by_id["a1"].flag_type == "impossible_travel"
    assert not by_id["n1"].is_flagged


def test_full_sample_pipeline_and_api_routes():
    h = health()
    assert h.status == "ok" and h.offline_only is True

    u = analyze_url(
        AnalyzeUrlRequest(
            url="https://sho.rt.test/719176",
            subject="Action required: verify your account",
            body="Scan the QR code to verify your identity immediately.",
            from_qr=True,
        )
    )
    assert u["success"] is True and u["safety"]["outbound_url_fetches"] == 0
    assert u["data"]["final_url"] == "https://login-portal-u020.test/auth?session=21395"

    res = run_sample_pipeline(RunSamplePipelineRequest(window_hours=24.0))
    assert res["success"] is True
    data = res["data"]
    assert len(data["emails"]) == 24
    assert data["compression"]["correlated_incidents"] == 12
    assert len(data["unmatched_phishing_email_ids"]) == 6
    assert data["safety"]["offline_only"] is True

    # Ensure every correlated incident maps cleanly to server webhook shape
    pipe = QuishTracePipeline(window_hours=24.0)
    full = pipe.run_full_pipeline(
        sorted((ROOT / "data/samples/emails").glob("*.eml")),
        auth_csv_path=ROOT / "data/samples/auth_logs.csv",
    )
    for inc in full["_raw_incidents"]:
        payload = inc.to_server_payload()
        for key in ("title", "summary", "userId", "severity", "riskScore", "source", "authLogEventIds", "recommendedActions"):
            assert key in payload
        assert payload["source"] == "ML"
        json.dumps(payload)


def main():
    tests = [
        test_webhook_hmac_matches_node_spec,
        test_extract_user_id,
        test_haversine_pune_to_frankfurt,
        test_hindi_marathi_content_scoring,
        test_phishing_vs_benign_url_scoring,
        test_log_anomaly_impossible_travel,
        test_full_sample_pipeline_and_api_routes,
    ]
    for fn in tests:
        fn()
        print(f"PASS  {fn.__name__}")
    print(f"\nAll {len(tests)} tests passed.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
One-shot bootstrap script for QuishTrace (FZ-1) live database sync.

1. Logs into the Express server (/api/auth/login) using ADMIN_EMAIL / ADMIN_PASSWORD.
2. Imports synthetic sample emails (/api/emails/import-sample) and auth logs (/api/auth-logs/import-sample).
3. Runs the offline Python ML & correlation pipeline and pushes HMAC-SHA256 signed
   URL verdicts, auth-log anomalies, and correlated incidents to the Express webhooks.

Usage (repo root, with server/ running):
  .venv\\Scripts\\python.exe scripts/bootstrap_live_demo.py

Reads defaults from server/.env when available (can be overridden by env vars).
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.core.pipeline import QuishTracePipeline
from backend.app.core.security import post_signed_webhook


def _load_dotenv(path: Path) -> dict[str, str]:
    vals: dict[str, str] = {}
    if not path.exists():
        return vals
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


def _post_json(url: str, payload: dict, token: str | None = None, timeout: float = 30.0) -> dict:
    raw = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace")
            return {"ok": True, "status": resp.status, "data": json.loads(text) if text else {}}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "error": exc.read().decode("utf-8", errors="replace")}
    except urllib.error.URLError as exc:
        return {"ok": False, "status": 0, "error": str(exc.reason)}


def main() -> int:
    env_file = _load_dotenv(ROOT / "server" / ".env")
    node_api = (os.getenv("NODE_API_URL") or f"http://localhost:{env_file.get('PORT', '5001')}/api").rstrip("/")
    email = os.getenv("ADMIN_EMAIL") or env_file.get("ADMIN_EMAIL", "analyst@quishtrace.local")
    password = os.getenv("ADMIN_PASSWORD") or env_file.get("ADMIN_PASSWORD", "")
    secret = os.getenv("ML_WEBHOOK_SECRET") or env_file.get("ML_WEBHOOK_SECRET", "")

    if not password or not secret:
        print("ERROR: ADMIN_PASSWORD and ML_WEBHOOK_SECRET are required (in env or server/.env).")
        return 1

    print(f"1/4 Logging in to {node_api}/auth/login as {email} ...")
    login = _post_json(f"{node_api}/auth/login", {"email": email, "password": password})
    if not login["ok"]:
        print(f"ERROR login failed ({login['status']}): {login.get('error')}")
        return 1
    token = ((login["data"] or {}).get("data") or {}).get("token")
    if not token:
        print("ERROR: login response did not include data.token")
        return 1

    print("2/4 Importing sample emails & auth logs into PostgreSQL ...")
    em_res = _post_json(f"{node_api}/emails/import-sample", {}, token=token, timeout=60.0)
    log_res = _post_json(f"{node_api}/auth-logs/import-sample", {}, token=token, timeout=60.0)
    print(f"    emails import: {'OK' if em_res['ok'] else em_res.get('error')}")
    print(f"    logs import:   {'OK' if log_res['ok'] else log_res.get('error')}")

    print("3/4 Running offline QuishTrace ML & correlation pipeline ...")
    email_paths = sorted((ROOT / "data" / "samples" / "emails").glob("*.eml"))
    auth_csv = ROOT / "data" / "samples" / "auth_logs.csv"
    pipe = QuishTracePipeline(window_hours=24.0)
    out = pipe.run_full_pipeline(email_paths=email_paths, auth_csv_path=auth_csv)
    raw_incidents = out["_raw_incidents"]
    raw_auth = out["_raw_auth_results"]

    print("4/4 Pushing HMAC-signed ML verdicts, anomalies, and correlated incidents ...")
    email_db_ids: dict[str, int] = {}
    url_db_ids: dict[str, list[int]] = {}
    urls_ok = 0
    for em in out["emails"]:
        code = em["email_id"]
        for idx, u in enumerate(em["url_results"], start=1):
            payload = {
                "eventId": f"quish-url-{code}-{idx}",
                "emailCode": code,
                "rawUrl": u["raw_url"],
                "finalUrl": u["final_url"],
                "redirectChain": u["redirect_chain"] or [u["raw_url"]],
                "verdict": u["verdict"],
                "confidence": round(u["confidence"], 4),
                "riskReasons": u["risk_reasons"][:12],
                "modelVersion": u["model_version"],
            }
            resp = post_signed_webhook(f"{node_api}/integrations/ml/url-results", payload, secret)
            if resp["ok"]:
                urls_ok += 1
                rec = (resp.get("response") or {}).get("data") or {}
                if isinstance(rec.get("id"), int):
                    url_db_ids.setdefault(code, []).append(rec["id"])
                if isinstance(rec.get("emailId"), int):
                    email_db_ids[code] = rec["emailId"]

    flagged_payloads = [a.to_server_payload() for a in raw_auth if a.is_flagged]
    auth_ok = 0
    for batch_idx, i in enumerate(range(0, len(flagged_payloads), 25), start=1):
        resp = post_signed_webhook(
            f"{node_api}/integrations/ml/auth-anomalies",
            {"eventId": f"quish-auth-batch-{batch_idx}", "results": flagged_payloads[i : i + 25]},
            secret,
            timeout=60.0,
        )
        if resp["ok"]:
            auth_ok += 1
        else:
            print(f"    WARNING auth batch {batch_idx} failed ({resp.get('status')}): {resp.get('error')}")

    inc_ok = 0
    for inc in raw_incidents:
        linked_e = [email_db_ids[inc.email_id]] if inc.email_id in email_db_ids else []
        linked_u = url_db_ids.get(inc.email_id, [])
        resp = post_signed_webhook(
            f"{node_api}/integrations/ml/incidents",
            inc.to_server_payload(email_ids=linked_e, url_ids=linked_u, event_id=f"quish-inc-{inc.email_id}"),
            secret,
        )
        if resp["ok"]:
            inc_ok += 1

    print(
        f"\nSync complete: urls_ok={urls_ok}, auth_batches_ok={auth_ok}, "
        f"incidents_ok={inc_ok}/{len(raw_incidents)}"
    )
    print(f"Alert compression: {out['compression']['alerts_merged_into_incidents']} chain alerts -> {out['compression']['correlated_incidents']} unified incidents ({out['compression']['chain_compression_ratio']}:1)")
    return 0 if inc_ok == len(raw_incidents) else 1


if __name__ == "__main__":
    raise SystemExit(main())

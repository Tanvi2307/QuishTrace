"""HMAC-SHA256 webhook signing matching server/src/utils/webhookSignature.ts."""
from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from typing import Any


def sign_webhook_body(raw_body: str, secret: str) -> str:
    """Return hex HMAC-SHA256 signature of exact raw JSON body string."""
    return hmac.new(secret.encode("utf-8"), raw_body.encode("utf-8"), hashlib.sha256).hexdigest()


def post_signed_webhook(
    url: str,
    payload: dict[str, Any],
    secret: str,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """POST JSON payload signed with x-ml-signature to the Node/Express server."""
    raw_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    headers = {"Content-Type": "application/json"}
    if secret:
        headers["x-ml-signature"] = sign_webhook_body(raw_body, secret)

    req = urllib.request.Request(
        url=url,
        data=raw_body.encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body_text = resp.read().decode("utf-8", errors="replace")
            return {"ok": True, "status": resp.status, "response": json.loads(body_text) if body_text else {}}
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode("utf-8", errors="replace")
        return {"ok": False, "status": exc.code, "error": body_text}
    except urllib.error.URLError as exc:
        return {"ok": False, "status": 0, "error": str(exc.reason)}

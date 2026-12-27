"""Checks QR extraction against the ground truth. Run from the repo root:
    python backend/tests/test_qr_extraction.py
(also works with pytest). The detector code never reads email_truth.json; only this test does.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from backend.app.modules.ingestion.eml_parser import parse_eml
from backend.app.modules.qr_extraction.decoder import decode_qr
from backend.app.modules.qr_extraction.resolver import load_redirect_map, resolve


def run():
    truth = json.loads((ROOT / "data/ground_truth/email_truth.json").read_text())
    rmap = load_redirect_map(ROOT / "data/samples/redirect_map.json")
    decoded_ok = resolved_ok = 0
    failures = []
    for t in truth:
        mail = parse_eml(ROOT / "data/samples/emails" / f"{t['email_id']}.eml")
        payloads = [p for _, img in mail.images for p in decode_qr(img)]
        if t["qr_url"] in payloads:
            decoded_ok += 1
            if resolve(t["qr_url"], rmap)[-1] == t["final_url"]:
                resolved_ok += 1
            else:
                failures.append((t["email_id"], "resolve"))
        else:
            failures.append((t["email_id"], "decode"))
    n = len(truth)
    print(f"QR decoded correctly:   {decoded_ok}/{n}")
    print(f"Final URL resolved:     {resolved_ok}/{n}")
    print(f"Failures: {failures or 'none'}")
    return decoded_ok == n and resolved_ok == n


def test_qr_extraction():
    assert run()


if __name__ == "__main__":
    sys.exit(0 if run() else 1)

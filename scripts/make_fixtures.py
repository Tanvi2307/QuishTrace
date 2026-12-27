#!/usr/bin/env python3
"""
Build INERT email fixtures (with QR codes) from data/ground_truth/scenarios.json.

Safety: every URL uses the reserved ".test" TLD (RFC 2606), which can never resolve
to a real site. Nothing here makes a network request.

Outputs:
  data/samples/emails/<email_id>.eml   what the detector reads
  data/samples/redirect_map.json       mock link-shortener redirects (offline)
  data/ground_truth/email_truth.json   expected QR URL per email (evaluation only)

Usage:  python scripts/make_fixtures.py --seed 42
"""
from __future__ import annotations

import argparse
import io
import json
import random
from datetime import datetime
from email.message import EmailMessage
from email.utils import format_datetime
from pathlib import Path

import qrcode

PHISH_SUBJECTS = [
    "Action required: verify your account to avoid suspension",
    "Your mailbox storage is full - scan to upgrade",
    "New MFA policy: re-authenticate within 24 hours",
    "Payroll update: confirm your details",
]
PHISH_BODIES = [
    "Dear user, your account will be suspended today. Scan the QR code below with your phone "
    "to verify your identity immediately.",
    "Your mailbox is almost full. Scan the attached QR code to upgrade your storage now, "
    "otherwise incoming mail will be rejected.",
    "IT Security: all employees must re-authenticate. Scan the QR code to continue. "
    "This request expires in 24 hours.",
]
BENIGN_SUBJECTS = ["Your event ticket", "Cafeteria menu for this week", "Workshop registration confirmed"]
BENIGN_BODIES = [
    "Thanks for registering. Show the QR code below at the entrance.",
    "This week's menu is attached as a QR code for the canteen display.",
    "Your workshop seat is confirmed. Scan the QR code at the desk to check in.",
]


def qr_png(url: str) -> bytes:
    img = qrcode.make(url, box_size=8, border=4)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def build_email(rng, sc, shortened: bool, inline: bool):
    em = sc["email"]
    phishing = em["kind"] == "phishing_qr"
    uid = sc["user_id"]
    if phishing:
        final_url = f"https://login-{rng.choice(['secure','verify','portal'])}-{uid}.test/auth?session={rng.randint(10000, 99999)}"
        qr_url = f"https://sho.rt.test/{rng.randint(100000, 999999)}" if shortened else final_url
        sender = rng.choice(["it-support@corp-secure-alerts.test", "hr-payroll@corp-notice.test"])
        subject, text = rng.choice(PHISH_SUBJECTS), rng.choice(PHISH_BODIES)
    else:
        final_url = f"https://tickets.events-example.test/e/{rng.randint(1000, 9999)}"
        qr_url = final_url
        sender = "events@campus-events.test"
        subject, text = rng.choice(BENIGN_SUBJECTS), rng.choice(BENIGN_BODIES)

    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, f"{uid}@corp.test", subject
    msg["Date"] = format_datetime(datetime.fromisoformat(em["received_at"].replace("Z", "+00:00")))
    msg["Message-ID"] = f"<{em['email_id']}@fixtures.test>"
    msg.set_content(text)
    png = qr_png(qr_url)
    if inline:
        msg.add_alternative(f'<html><body><p>{text}</p><img src="cid:qr1"></body></html>', subtype="html")
        msg.get_payload()[1].add_related(png, "image", "png", cid="<qr1>")
    else:
        msg.add_attachment(png, maintype="image", subtype="png", filename="qr.png")
    return msg, qr_url, final_url


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--scenarios", default="data/ground_truth/scenarios.json")
    ap.add_argument("--out", default="data/samples")
    ap.add_argument("--truth-out", dest="truth_out", default="data/ground_truth")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    scenarios = json.loads(Path(args.scenarios).read_text())
    out_dir = Path(args.out) / "emails"
    out_dir.mkdir(parents=True, exist_ok=True)
    Path(args.truth_out).mkdir(parents=True, exist_ok=True)

    redirect_map, truth = {}, []
    for sc in scenarios:
        if not sc["email"]:
            continue
        shortened = sc["email"]["kind"] == "phishing_qr" and rng.random() < 0.5
        inline = rng.random() < 0.5
        msg, qr_url, final_url = build_email(rng, sc, shortened, inline)
        (out_dir / f"{sc['email']['email_id']}.eml").write_bytes(bytes(msg))
        if shortened:
            redirect_map[qr_url] = final_url
        truth.append({"email_id": sc["email"]["email_id"], "scenario_id": sc["scenario_id"],
                      "user_id": sc["user_id"], "kind": sc["email"]["kind"],
                      "qr_url": qr_url, "final_url": final_url,
                      "shortened": shortened, "image_inline": inline})

    Path(args.out, "redirect_map.json").write_text(json.dumps(redirect_map, indent=2))
    Path(args.truth_out, "email_truth.json").write_text(json.dumps(truth, indent=2))
    print(f"emails: {len(truth)} (shortened links: {len(redirect_map)}) -> {out_dir}")


if __name__ == "__main__":
    main()

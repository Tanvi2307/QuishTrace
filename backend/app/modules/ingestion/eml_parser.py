"""Parse a .eml file into plain fields plus any image bytes (inline or attached).

Nothing here opens a URL. It only reads the email file.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from pathlib import Path

# Deliberately simple. Good enough for the fixtures; real mail needs a stricter parser.
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


@dataclass
class ParsedEmail:
    email_id: str
    sender: str
    recipient: str
    subject: str
    date: str
    body_text: str
    text_urls: list = field(default_factory=list)
    images: list = field(default_factory=list)  # [(part_name, bytes)]


def parse_eml(path) -> ParsedEmail:
    path = Path(path)
    msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())

    body_parts, images = [], []
    for i, part in enumerate(msg.walk()):
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html") and not part.get_filename():
            body_parts.append(part.get_content())
        elif ctype.startswith("image/"):
            name = part.get_filename() or part.get("Content-ID") or f"inline-{i}"
            images.append((str(name).strip("<>"), part.get_payload(decode=True)))
    body = "\n".join(body_parts)

    return ParsedEmail(
        email_id=path.stem,
        sender=str(msg["From"] or ""),
        recipient=str(msg["To"] or ""),
        subject=str(msg["Subject"] or ""),
        date=str(msg["Date"] or ""),
        body_text=body,
        text_urls=sorted(set(URL_RE.findall(body))),
        images=images,
    )

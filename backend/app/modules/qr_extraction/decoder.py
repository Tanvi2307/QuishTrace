"""Decode QR codes from image bytes, locally, without visiting anything."""
from __future__ import annotations

import cv2
import numpy as np


def _variants(img):
    """Try the image as-is, then a few cheap clean-ups that help with blur or low contrast."""
    yield img
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if img.ndim == 3 else img
    yield gray
    yield cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
    _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    yield otsu
    # Many scanners need a quiet zone; add one if the image is cropped tight.
    yield cv2.copyMakeBorder(gray, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)


def decode_qr(image_bytes: bytes) -> list:
    """Return the list of distinct QR payload strings found in the image (may be empty)."""
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return []
    detector = cv2.QRCodeDetector()
    for variant in _variants(img):
        found = []
        try:
            ok, decoded, _, _ = detector.detectAndDecodeMulti(variant)
            if ok:
                found = [d for d in decoded if d]
        except cv2.error:
            pass
        if not found:
            data, _, _ = detector.detectAndDecode(variant)
            if data:
                found = [data]
        if found:
            return sorted(set(found))
    return []

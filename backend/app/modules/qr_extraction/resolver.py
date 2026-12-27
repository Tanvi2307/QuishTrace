"""Resolve shortened links OFFLINE using a mock redirect map.

The problem statement says live suspicious destinations must not be opened, so we
never make a network request. In the prototype, redirects come from a local JSON file.
(A production system would resolve them in an isolated sandbox.)
"""
from __future__ import annotations

import json
from pathlib import Path


def load_redirect_map(path) -> dict:
    p = Path(path)
    return json.loads(p.read_text()) if p.exists() else {}


def resolve(url: str, redirect_map: dict, max_hops: int = 5) -> list:
    """Return the chain [url, hop1, ..., final]. Stops on unknown URLs or loops."""
    chain = [url]
    while chain[-1] in redirect_map and len(chain) <= max_hops:
        nxt = redirect_map[chain[-1]]
        if nxt in chain:
            break
        chain.append(nxt)
    return chain

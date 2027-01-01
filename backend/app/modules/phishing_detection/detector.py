"""Hybrid offline phishing risk detector combining UCI ML model, URL lexical cues, and content cues."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from .content_scorer import score_email_content
from .url_features import extract_lexical_features, extract_uci_url_features, score_url_lexical

DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[3] / "models" / "uci_url_only_model.joblib"


@dataclass
class UrlVerdict:
    raw_url: str
    final_url: str
    redirect_chain: list[str]
    verdict: str  # BENIGN | SUSPICIOUS | MALICIOUS
    confidence: float  # 0..1 calibrated risk score
    uci_ml_probability: float | None
    lexical_score: float
    content_score: float
    redirect_obfuscated: bool
    risk_reasons: list[str] = field(default_factory=list)
    source: str = "ML"
    model_version: str = "quish-hybrid-v1"
    from_qr: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_server_payload(self, email_code: str | None = None, event_id: str | None = None) -> dict[str, Any]:
        """Format payload matching server/src/validators/incident.validator.ts mlUrlResultSchema."""
        payload: dict[str, Any] = {
            "rawUrl": self.raw_url,
            "finalUrl": self.final_url,
            "redirectChain": self.redirect_chain or [self.raw_url],
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "riskReasons": self.risk_reasons[:12],
            "modelVersion": self.model_version,
        }
        if email_code:
            payload["emailCode"] = email_code
        if event_id:
            payload["eventId"] = event_id
        return payload


class PhishingDetector:
    """Offline phishing scorer fusing UCI URL-only ML, lexical features, redirect obfuscation, and content cues."""

    def __init__(self, model_path: str | Path | None = DEFAULT_MODEL_PATH):
        self.model = None
        self.features: list[str] = []
        self.uci_model_version = "unavailable"
        self.uci_threshold_low_fpr = 0.5
        if model_path:
            p = Path(model_path)
            if p.exists():
                bundle = joblib.load(p)
                self.model = bundle.get("model")
                self.features = list(bundle.get("features", []))
                self.uci_model_version = str(bundle.get("model_version", "uci-url8"))
                self.uci_threshold_low_fpr = float(bundle.get("threshold_low_fpr", 0.5))

    @property
    def model_version(self) -> str:
        return f"quish-hybrid+{self.uci_model_version}"

    def _predict_uci_proba(self, url: str) -> float | None:
        if self.model is None or not self.features:
            return None
        feats = extract_uci_url_features(url)
        row = pd.DataFrame([[feats[col] for col in self.features]], columns=self.features)
        prob = float(self.model.predict_proba(row)[0][1])
        return round(prob, 4)

    @staticmethod
    def _verdict_from_score(score: float) -> str:
        if score >= 0.65:
            return "MALICIOUS"
        if score >= 0.35:
            return "SUSPICIOUS"
        return "BENIGN"

    def score_url(
        self,
        raw_url: str,
        redirect_chain: list[str] | None = None,
        subject: str = "",
        body: str = "",
        sender: str = "",
        from_qr: bool = False,
    ) -> UrlVerdict:
        chain = redirect_chain or [raw_url]
        final_url = chain[-1]
        redirect_obfuscated = len(chain) > 1

        raw_lex_feats = extract_lexical_features(raw_url)
        final_lex_feats = extract_lexical_features(final_url)

        raw_lex_score, raw_reasons = score_url_lexical(raw_lex_feats)
        final_lex_score, final_reasons = score_url_lexical(final_lex_feats)

        lexical_score = max(raw_lex_score, final_lex_score)
        uci_prob_raw = self._predict_uci_proba(raw_url)
        uci_prob_final = self._predict_uci_proba(final_url)
        uci_prob = (
            max(uci_prob_raw, uci_prob_final)
            if (uci_prob_raw is not None and uci_prob_final is not None)
            else (uci_prob_final if uci_prob_final is not None else uci_prob_raw)
        )

        content_score, content_reasons = score_email_content(subject, body, sender)

        reasons: list[str] = []
        if from_qr:
            reasons.append("Hidden URL extracted from embedded QR code image")
        if redirect_obfuscated:
            reasons.append(f"Offline redirect unshortened ({len(chain) - 1} hop): {raw_url} -> {final_url}")
        for r in final_reasons + raw_reasons + content_reasons:
            if r not in reasons:
                reasons.append(r)

        # Weighted fusion: lexical + content carry stronger offline signal than 8-bit UCI alone.
        if uci_prob is not None:
            fused = 0.45 * lexical_score + 0.35 * content_score + 0.20 * uci_prob
        else:
            fused = 0.56 * lexical_score + 0.44 * content_score

        if redirect_obfuscated:
            fused += 0.08
        if uci_prob is not None and uci_prob >= self.uci_threshold_low_fpr:
            reasons.append(f"UCI URL-only ML model flagged high phishing probability ({uci_prob:.2f})")
            fused += 0.05

        fused = round(min(1.0, max(0.0, fused)), 4)
        verdict = self._verdict_from_score(fused)

        if not reasons:
            reasons.append("No phishing indicators detected in URL or message content")

        return UrlVerdict(
            raw_url=raw_url,
            final_url=final_url,
            redirect_chain=chain,
            verdict=verdict,
            confidence=fused,
            uci_ml_probability=uci_prob,
            lexical_score=lexical_score,
            content_score=content_score,
            redirect_obfuscated=redirect_obfuscated,
            risk_reasons=reasons,
            source="ML",
            model_version=self.model_version,
            from_qr=from_qr,
        )

    def score_email(
        self,
        email_id: str,
        sender: str,
        subject: str,
        body: str,
        text_urls: list[str],
        qr_chains: list[list[str]],
    ) -> dict[str, Any]:
        """Score all plain-text and QR-decoded URLs inside an email and return an aggregate email verdict."""
        url_results: list[UrlVerdict] = []
        for url in text_urls:
            url_results.append(
                self.score_url(url, redirect_chain=[url], subject=subject, body=body, sender=sender, from_qr=False)
            )
        for chain in qr_chains:
            if not chain:
                continue
            url_results.append(
                self.score_url(
                    chain[0],
                    redirect_chain=chain,
                    subject=subject,
                    body=body,
                    sender=sender,
                    from_qr=True,
                )
            )

        if url_results:
            top = max(url_results, key=lambda r: r.confidence)
            email_score = top.confidence
            email_verdict = top.verdict
            reasons = top.risk_reasons
        else:
            content_score, content_reasons = score_email_content(subject, body, sender)
            email_score = round(content_score * 0.8, 4)
            email_verdict = self._verdict_from_score(email_score)
            reasons = content_reasons or ["No URLs or QR payloads found"]

        return {
            "email_id": email_id,
            "verdict": email_verdict,
            "score": email_score,
            "is_phishing": email_verdict in ("SUSPICIOUS", "MALICIOUS"),
            "risk_reasons": reasons,
            "url_results": [r.to_dict() for r in url_results],
            "model_version": self.model_version,
            "source": "ML",
        }

    def baseline_text_urls_only(
        self,
        email_id: str,
        text_urls: list[str],
    ) -> dict[str, Any]:
        """Baseline 1: plain-text-only URL scanner (no QR decoding, no content cues)."""
        if not text_urls:
            return {
                "email_id": email_id,
                "verdict": "BENIGN",
                "score": 0.0,
                "is_phishing": False,
                "risk_reasons": ["No plain-text URLs present (image QR blind spot)"],
            }
        scores = []
        for u in text_urls:
            lex_s, _ = score_url_lexical(extract_lexical_features(u))
            uci_p = self._predict_uci_proba(u) or 0.0
            scores.append(0.6 * lex_s + 0.4 * uci_p)
        best = max(scores)
        verdict = self._verdict_from_score(best)
        return {
            "email_id": email_id,
            "verdict": verdict,
            "score": round(best, 4),
            "is_phishing": verdict in ("SUSPICIOUS", "MALICIOUS"),
            "risk_reasons": ["Text-only URL baseline"],
        }

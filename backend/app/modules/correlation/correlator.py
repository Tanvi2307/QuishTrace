"""Cross-channel incident correlator merging email/QR phishing signals with post-email login anomalies."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from backend.app.modules.log_anomaly.detector import AuthAnomalyResult, parse_utc

USER_ID_RE = re.compile(r"([a-zA-Z0-9._-]+)(?:@|$)")


def extract_user_id(recipient: str) -> str:
    """Extract normalized user_id from an email To header (e.g. 'u032@corp.test' -> 'u032')."""
    text = (recipient or "").strip()
    if "<" in text and ">" in text:
        text = text.split("<", 1)[1].split(">", 1)[0].strip()
    if "," in text:
        text = text.split(",", 1)[0].strip()
    m = USER_ID_RE.match(text)
    return m.group(1).lower() if m else text.lower()


def parse_email_timestamp(date_str: str) -> datetime | None:
    if not date_str:
        return None
    try:
        dt = parsedate_to_datetime(date_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        try:
            return parse_utc(date_str)
        except Exception:
            return None


@dataclass
class TimelineEvent:
    timestamp_utc: str
    stage: str  # EMAIL_QR_INGESTED | URL_CONTENT_SCORED | LOGIN_ANOMALY
    title: str
    detail: str
    evidence_id: str
    risk_score: float | None = None


@dataclass
class CorrelatedIncident:
    incident_id: str
    user_id: str
    email_id: str
    title: str
    summary: str
    severity: str  # LOW | MEDIUM | HIGH | CRITICAL
    risk_score: int  # 0..100
    confidence: float  # 0..1
    phishing_score: float
    anomaly_score: float
    delta_minutes: float
    anomaly_types: list[str]
    auth_event_ids: list[str]
    raw_url: str | None
    final_url: str | None
    merge_rationale: str
    timeline: list[TimelineEvent] = field(default_factory=list)
    recommended_actions: list[dict[str, str]] = field(default_factory=list)
    source: str = "ML"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_server_payload(
        self,
        email_ids: list[int] | None = None,
        url_ids: list[int] | None = None,
        event_id: str | None = None,
    ) -> dict[str, Any]:
        """Match server/src/validators/incident.validator.ts createIncidentSchema."""
        payload: dict[str, Any] = {
            "title": self.title[:200],
            "summary": self.summary[:3000],
            "userId": self.user_id[:80],
            "severity": self.severity,
            "riskScore": self.risk_score,
            "source": "ML",
            "emailIds": email_ids or [],
            "urlIds": url_ids or [],
            "authLogEventIds": self.auth_event_ids,
            "recommendedActions": self.recommended_actions,
        }
        if event_id:
            payload["eventId"] = event_id
        return payload


class IncidentCorrelator:
    """Temporal + identity correlator with strict precision guards to prevent false alert merges."""

    def __init__(self, window_hours: float = 24.0):
        self.window_hours = window_hours

    @staticmethod
    def _severity_from_risk(risk_score: int) -> str:
        if risk_score >= 85:
            return "CRITICAL"
        if risk_score >= 70:
            return "HIGH"
        if risk_score >= 45:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _build_actions(user_id: str, anomaly_types: list[str], final_url: str | None) -> list[dict[str, str]]:
        actions = [
            {
                "title": f"Revoke active sessions for {user_id}",
                "detail": "Invalidate SSO/MFA refresh tokens and force a password reset from a trusted device.",
                "priority": "HIGH",
            },
            {
                "title": "Block decoded phishing destination",
                "detail": f"Add '{final_url or 'extracted QR domain'}' to email gateway and DNS/proxy blocklists.",
                "priority": "HIGH",
            },
            {
                "title": "Verify recent account activity with user",
                "detail": "Confirm whether the flagged post-email sign-in originated from the employee.",
                "priority": "MEDIUM",
            },
        ]
        if "impossible_travel" in anomaly_types:
            actions.append(
                {
                    "title": "Audit geo-access logs for lateral movement",
                    "detail": "Check mailbox forwarding rules, OAuth grants, and file downloads after the impossible-travel event.",
                    "priority": "HIGH",
                }
            )
        return actions

    def correlate(
        self,
        email_records: list[dict[str, Any]],
        auth_results: list[AuthAnomalyResult],
    ) -> dict[str, Any]:
        """Link flagged phishing emails with subsequent anomalous logins for the same user.

        Precision guards:
          1. Email must be scored SUSPICIOUS or MALICIOUS.
          2. Auth event must be flagged anomalous.
          3. Exact normalized user_id match.
          4. Causal ordering: 0 < (login_ts - email_ts) <= window_hours.
          5. Each anomalous login binds to its closest preceding phishing email for that user.
        """
        phish_emails: list[dict[str, Any]] = []
        for rec in email_records:
            if not rec.get("is_phishing"):
                continue
            email_dt = parse_email_timestamp(str(rec.get("date", "")))
            user_id = rec.get("user_id") or extract_user_id(str(rec.get("recipient", "")))
            if not email_dt or not user_id:
                continue
            phish_emails.append({**rec, "_dt": email_dt, "_user_id": user_id.lower()})

        flagged_logs = [a for a in auth_results if a.is_flagged]
        window_sec = self.window_hours * 3600.0

        # Group matched anomalous events by their best preceding phishing email.
        grouped: dict[str, tuple[dict[str, Any], list[tuple[AuthAnomalyResult, float]]]] = {}
        matched_auth_ids: set[str] = set()

        phish_by_user: dict[str, list[dict[str, Any]]] = {}
        for em in phish_emails:
            phish_by_user.setdefault(em["_user_id"], []).append(em)

        for log in flagged_logs:
            candidates = phish_by_user.get(log.user_id.lower(), [])
            if not candidates:
                continue
            login_dt = parse_utc(log.timestamp_utc)
            best_email = None
            best_delta = None
            for em in candidates:
                delta_sec = (login_dt - em["_dt"]).total_seconds()
                if 0 < delta_sec <= window_sec:
                    if best_delta is None or delta_sec < best_delta:
                        best_delta = delta_sec
                        best_email = em
            if best_email is not None and best_delta is not None:
                eid = best_email["email_id"]
                grouped.setdefault(eid, (best_email, []))[1].append((log, best_delta / 60.0))
                matched_auth_ids.add(log.event_id)

        incidents: list[CorrelatedIncident] = []
        matched_email_ids: set[str] = set()

        for idx, (eid, (em, log_pairs)) in enumerate(
            sorted(grouped.items(), key=lambda kv: kv[1][0]["_dt"]), start=1
        ):
            matched_email_ids.add(eid)
            log_pairs.sort(key=lambda pair: parse_utc(pair[0].timestamp_utc))
            first_log, first_delta_min = log_pairs[0]
            email_dt: datetime = em["_dt"]
            user_id: str = em["_user_id"]

            phish_score = float(em.get("score", 0.0))
            max_anom_score = max(lp[0].flag_score for lp in log_pairs)
            anomaly_types = sorted({lp[0].flag_type for lp in log_pairs if lp[0].flag_type})
            auth_ids = [lp[0].event_id for lp in log_pairs]

            # Weighted risk fusion (email/QR phishing risk + post-email anomaly severity).
            fused_prob = min(1.0, 0.50 * phish_score + 0.50 * max_anom_score + 0.08)
            risk_score = int(round(fused_prob * 100))
            severity = self._severity_from_risk(risk_score)

            url_results = em.get("url_results") or []
            top_url = max(url_results, key=lambda u: u.get("confidence", 0.0)) if url_results else None
            raw_url = top_url.get("raw_url") if top_url else None
            final_url = top_url.get("final_url") if top_url else None

            subject = str(em.get("subject", "(no subject)"))
            timeline = [
                TimelineEvent(
                    timestamp_utc=email_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    stage="EMAIL_QR_INGESTED",
                    title=f"QR Phishing Email Ingested ({eid})",
                    detail=f"Subject: \"{subject}\" from {em.get('sender', 'unknown')} to {user_id} (offline parse, 0 live fetches).",
                    evidence_id=eid,
                    risk_score=None,
                ),
                TimelineEvent(
                    timestamp_utc=email_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    stage="URL_CONTENT_SCORED",
                    title=f"URL & Content Scored ({em.get('verdict', 'SUSPICIOUS')}: {phish_score:.2f})",
                    detail=(
                        f"{raw_url} -> {final_url}. Top cues: "
                        + "; ".join((em.get("risk_reasons") or [])[:3])
                    ),
                    evidence_id=raw_url or eid,
                    risk_score=round(phish_score, 4),
                ),
            ]
            for log, dmin in log_pairs:
                timeline.append(
                    TimelineEvent(
                        timestamp_utc=log.timestamp_utc,
                        stage="LOGIN_ANOMALY",
                        title=f"Login Anomaly: {log.flag_type} ({log.city}, {log.country})",
                        detail=(
                            f"Event {log.event_id} (+{dmin:.1f} min after email). "
                            + "; ".join(log.reasons[:2])
                        ),
                        evidence_id=log.event_id,
                        risk_score=round(log.flag_score, 4),
                    )
                )

            merge_rationale = (
                f"Linked by exact user_id='{user_id}' with causal order email_ts < login_ts "
                f"(Δt = {first_delta_min:.1f} min ≤ {self.window_hours:.0f}h window); "
                f"merged 1 phishing email + 1 URL verdict + {len(log_pairs)} auth anomaly event(s)."
            )
            summary = (
                f"Unified quishing-to-compromise chain detected for {user_id}. "
                f"Email '{eid}' (\"{subject}\") carried a {em.get('verdict', 'SUSPICIOUS').lower()} QR payload "
                f"(score {phish_score:.2f}) resolving offline to {final_url or 'N/A'}. "
                f"{first_delta_min:.1f} minutes later, {len(log_pairs)} anomalous login event(s) "
                f"({', '.join(anomaly_types)}) occurred. {merge_rationale}"
            )
            title = f"Quishing-to-Incident: {user_id} ({', '.join(anomaly_types)})"

            incidents.append(
                CorrelatedIncident(
                    incident_id=f"INC-2027-{idx:03d}",
                    user_id=user_id,
                    email_id=eid,
                    title=title,
                    summary=summary,
                    severity=severity,
                    risk_score=risk_score,
                    confidence=round(fused_prob, 4),
                    phishing_score=round(phish_score, 4),
                    anomaly_score=round(max_anom_score, 4),
                    delta_minutes=round(first_delta_min, 2),
                    anomaly_types=anomaly_types,
                    auth_event_ids=auth_ids,
                    raw_url=raw_url,
                    final_url=final_url,
                    merge_rationale=merge_rationale,
                    timeline=timeline,
                    recommended_actions=self._build_actions(user_id, anomaly_types, final_url),
                )
            )

        unmatched_phish_emails = [em["email_id"] for em in phish_emails if em["email_id"] not in matched_email_ids]
        unmatched_auth_anomalies = [a.event_id for a in flagged_logs if a.event_id not in matched_auth_ids]

        # Siloed alert count vs unified output for correlated chains
        alerts_merged_from = sum(2 + len(inc.auth_event_ids) for inc in incidents)
        total_raw_alerts = len(phish_emails) + sum(len(em.get("url_results") or []) for em in phish_emails) + len(flagged_logs)
        unified_plus_standalone = len(incidents) + len(unmatched_phish_emails) + len(unmatched_auth_anomalies)

        return {
            "incidents": incidents,
            "unmatched_phishing_email_ids": unmatched_phish_emails,
            "unmatched_auth_anomaly_ids": unmatched_auth_anomalies,
            "compression": {
                "window_hours": self.window_hours,
                "correlated_incidents": len(incidents),
                "alerts_merged_into_incidents": alerts_merged_from,
                "chain_compression_ratio": (
                    round(alerts_merged_from / len(incidents), 2) if incidents else 0.0
                ),
                "total_siloed_alerts": total_raw_alerts,
                "total_output_items_after_correlation": unified_plus_standalone,
                "overall_alert_reduction_pct": (
                    round(100.0 * (1.0 - unified_plus_standalone / total_raw_alerts), 1)
                    if total_raw_alerts > 0
                    else 0.0
                ),
            },
        }

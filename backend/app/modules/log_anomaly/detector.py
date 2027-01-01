"""Authentication log anomaly detection (Haversine impossible travel, new geo/device, odd hours, Isolation Forest)."""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

EARTH_RADIUS_KM = 6371.0
MAX_REALISTIC_SPEED_KMH = 900.0
MIN_TRAVEL_DISTANCE_KM = 100.0
ODD_HOURS_CIRCULAR_DIST_THRESHOLD = 7.0


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometers between two latitude/longitude points."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


def parse_utc(ts: str | datetime) -> datetime:
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    s = str(ts).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _circular_hour_center(hours: list[float]) -> float:
    angles = [2 * math.pi * h / 24.0 for h in hours]
    mean_sin = sum(math.sin(a) for a in angles) / len(angles)
    mean_cos = sum(math.cos(a) for a in angles) / len(angles)
    angle = math.atan2(mean_sin, mean_cos)
    if angle < 0:
        angle += 2 * math.pi
    return angle * 24.0 / (2 * math.pi)


def _circular_hour_distance(h1: float, h2: float) -> float:
    diff = abs(h1 - h2) % 24.0
    return min(diff, 24.0 - diff)


@dataclass
class AuthAnomalyResult:
    event_id: str
    user_id: str
    timestamp_utc: str
    city: str
    country: str
    device_id: str
    ip: str
    is_flagged: bool
    flag_type: str | None
    flag_score: float
    reasons: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    source: str = "ML"
    model_version: str = "quish-log-hybrid-v1"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_server_payload(self) -> dict[str, Any]:
        """Match server/src/validators/incident.validator.ts mlAuthAnomalySchema item."""
        return {
            "authEventId": self.event_id,
            "isFlagged": self.is_flagged,
            "flagType": self.flag_type,
            "flagScore": round(self.flag_score, 4),
            "modelVersion": self.model_version,
        }


class LogAnomalyDetector:
    """Per-user behavioral anomaly detector with rule explanations + Isolation Forest score."""

    def __init__(
        self,
        max_speed_kmh: float = MAX_REALISTIC_SPEED_KMH,
        min_distance_km: float = MIN_TRAVEL_DISTANCE_KM,
        odd_hour_distance: float = ODD_HOURS_CIRCULAR_DIST_THRESHOLD,
        use_isolation_forest: bool = True,
        random_state: int = 42,
    ):
        self.max_speed_kmh = max_speed_kmh
        self.min_distance_km = min_distance_km
        self.odd_hour_distance = odd_hour_distance
        self.use_isolation_forest = use_isolation_forest
        self.random_state = random_state
        self.model_version = "quish-log-hybrid-v1" if use_isolation_forest else "quish-log-rules-v1"

    def analyze_df(self, df: pd.DataFrame) -> list[AuthAnomalyResult]:
        if df.empty:
            return []

        work = df.copy()
        work["_dt"] = work["timestamp_utc"].apply(parse_utc)
        work = work.sort_values(["user_id", "_dt", "event_id"]).reset_index(drop=True)
        work["_hour"] = work["_dt"].apply(lambda d: d.hour + d.minute / 60.0)

        # Build robust per-user profiles using majority frequencies (resistant to rare attacks).
        user_profiles: dict[str, dict[str, Any]] = {}
        for uid, grp in work.groupby("user_id"):
            city_counts = grp["city"].value_counts()
            device_counts = grp["device_id"].value_counts()
            country_counts = grp["country"].value_counts()
            # A city/device must represent a meaningful share of user history to be baseline
            # (prevents a 2-4 event attack burst from poisoning the user's known profile).
            min_seen = max(2, math.ceil(0.15 * len(grp))) if len(grp) >= 5 else 1
            known_cities = set(city_counts[city_counts >= min_seen].index)
            known_countries = set(country_counts[country_counts >= min_seen].index)
            known_devices = set(device_counts[device_counts >= min_seen].index)

            # Restrict hour baseline to events on known devices to avoid attack-hour drift.
            base_hours = grp.loc[grp["device_id"].isin(known_devices), "_hour"].tolist() or grp["_hour"].tolist()
            center_hour = _circular_hour_center(base_hours)
            home_city = str(city_counts.index[0])
            home_row = grp[grp["city"] == home_city].iloc[0]

            user_profiles[uid] = {
                "known_cities": known_cities,
                "known_countries": known_countries,
                "known_devices": known_devices,
                "center_hour": center_hour,
                "home_lat": float(home_row["lat"]),
                "home_lon": float(home_row["lon"]),
                "home_city": home_city,
            }

        # Pass 1: deterministic behavioral signals + numeric feature matrix for Isolation Forest.
        meta_rows: list[dict[str, Any]] = []
        feat_rows: list[list[float]] = []

        for uid, grp in work.groupby("user_id", sort=False):
            prof = user_profiles[uid]
            prev = None
            for _, row in grp.iterrows():
                lat, lon = float(row["lat"]), float(row["lon"])
                city, country = str(row["city"]), str(row["country"])
                device_id = str(row["device_id"])
                hr = float(row["_hour"])
                dt = row["_dt"]

                dist_prev = 0.0
                speed_kmh = 0.0
                elapsed_min = None
                prev_city = None
                if prev is not None:
                    elapsed_h = (dt - prev["_dt"]).total_seconds() / 3600.0
                    elapsed_min = round(elapsed_h * 60.0, 2)
                    dist_prev = haversine_km(float(prev["lat"]), float(prev["lon"]), lat, lon)
                    prev_city = str(prev["city"])
                    if elapsed_h > 0:
                        speed_kmh = dist_prev / elapsed_h
                    elif dist_prev > self.min_distance_km:
                        speed_kmh = float("inf")

                dist_home = haversine_km(prof["home_lat"], prof["home_lon"], lat, lon)
                hour_dist = _circular_hour_distance(hr, prof["center_hour"])

                is_new_city = city not in prof["known_cities"]
                is_new_country = country not in prof["known_countries"]
                is_new_device = device_id not in prof["known_devices"]

                # Rules
                impossible_travel = (
                    prev is not None
                    and dist_prev >= self.min_distance_km
                    and speed_kmh > self.max_speed_kmh
                )
                new_geo_new_device = is_new_device and (is_new_country or is_new_city)
                odd_hours = hour_dist >= self.odd_hour_distance

                reasons: list[str] = []
                types: list[str] = []
                rule_score = 0.0

                if new_geo_new_device:
                    types.append("new_geo_new_device")
                    scope = "country" if is_new_country else "city"
                    reasons.append(
                        f"Login from unseen {scope} ({city}, {country}) on unseen device '{device_id}'"
                    )
                    rule_score = max(rule_score, 0.85 if is_new_country else 0.75)

                if odd_hours:
                    types.append("odd_hours")
                    reasons.append(
                        f"Off-hours login at {dt.strftime('%H:%M')} UTC ({hour_dist:.1f}h from user's usual "
                        f"{prof['center_hour']:.1f} UTC center)"
                    )
                    rule_score = max(rule_score, 0.68)

                if impossible_travel:
                    types.append("impossible_travel")
                    spd_label = f"{int(speed_kmh):,}" if math.isfinite(speed_kmh) else "instant"
                    reasons.append(
                        f"Impossible travel: {prev_city} -> {city} ({int(dist_prev):,} km in {elapsed_min} min, "
                        f"implied {spd_label} km/h > {int(self.max_speed_kmh)} km/h)"
                    )
                    rule_score = max(rule_score, 0.92 if speed_kmh > 2000 else 0.78)

                meta_rows.append(
                    {
                        "event_id": str(row["event_id"]),
                        "user_id": str(uid),
                        "timestamp_utc": str(row["timestamp_utc"]),
                        "city": city,
                        "country": country,
                        "device_id": device_id,
                        "ip": str(row["ip"]),
                        "types": types,
                        "reasons": reasons,
                        "rule_score": rule_score,
                        "details": {
                            "prev_city": prev_city,
                            "dist_from_prev_km": round(dist_prev, 1),
                            "elapsed_minutes": elapsed_min,
                            "implied_speed_kmh": round(speed_kmh, 1) if math.isfinite(speed_kmh) else None,
                            "dist_from_home_km": round(dist_home, 1),
                            "hour_dist_from_center": round(hour_dist, 2),
                            "is_new_city": is_new_city,
                            "is_new_country": is_new_country,
                            "is_new_device": is_new_device,
                        },
                    }
                )
                feat_rows.append(
                    [
                        math.sin(2 * math.pi * hr / 24.0),
                        math.cos(2 * math.pi * hr / 24.0),
                        hour_dist,
                        float(is_new_city),
                        float(is_new_country),
                        float(is_new_device),
                        min(dist_home, 20000.0) / 1000.0,
                        min(speed_kmh if math.isfinite(speed_kmh) else 20000.0, 20000.0) / 1000.0,
                    ]
                )

                # Update prev pointer only with events that aren't obviously impossible jumps
                # so one spoofed login doesn't cascade an impossible-travel alert on the next normal login.
                if not impossible_travel and not new_geo_new_device:
                    prev = row

        # Pass 2: optional Isolation Forest supporting anomaly score.
        iso_scores = np.zeros(len(meta_rows), dtype=float)
        if self.use_isolation_forest and len(meta_rows) >= 25:
            X = np.array(feat_rows, dtype=float)
            iso = IsolationForest(
                n_estimators=150,
                contamination=0.015,
                random_state=self.random_state,
            )
            iso.fit(X)
            raw_decision = -iso.decision_function(X)  # higher = more anomalous
            mn, mx = float(raw_decision.min()), float(raw_decision.max())
            if mx > mn:
                iso_scores = (raw_decision - mn) / (mx - mn)

        results: list[AuthAnomalyResult] = []
        for meta, iso_s in zip(meta_rows, iso_scores):
            types = meta["types"]
            reasons = list(meta["reasons"])
            rule_s = float(meta["rule_score"])
            is_flagged = len(types) > 0
            flag_type = types[0] if types else None
            if is_flagged:
                # Blend rule certainty with Isolation Forest context, keeping score high for clear rule hits.
                score = round(min(1.0, max(rule_s, 0.75 * rule_s + 0.25 * float(iso_s))), 4)
            else:
                score = round(min(0.45, 0.4 * float(iso_s)), 4)

            details = dict(meta["details"])
            details["isolation_forest_score"] = round(float(iso_s), 4)
            details["all_flag_types"] = types

            results.append(
                AuthAnomalyResult(
                    event_id=meta["event_id"],
                    user_id=meta["user_id"],
                    timestamp_utc=meta["timestamp_utc"],
                    city=meta["city"],
                    country=meta["country"],
                    device_id=meta["device_id"],
                    ip=meta["ip"],
                    is_flagged=is_flagged,
                    flag_type=flag_type,
                    flag_score=score,
                    reasons=reasons,
                    details=details,
                    source="ML",
                    model_version=self.model_version,
                )
            )
        return results

    def analyze_events(self, events: list[dict[str, Any]]) -> list[AuthAnomalyResult]:
        if not events:
            return []
        return self.analyze_df(pd.DataFrame(events))

    def analyze_csv(self, csv_path: str | pd.io.common.FilePath) -> list[AuthAnomalyResult]:
        return self.analyze_df(pd.read_csv(csv_path))

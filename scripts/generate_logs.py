#!/usr/bin/env python3
"""
Synthetic authentication-log generator for the FZ-1 prototype
(Quishing-to-Incident).

Everything produced here is SYNTHETIC: no real people, accounts or IP addresses.

Outputs:
  data/samples/auth_logs.csv               what the detector is allowed to see (NO labels)
  data/ground_truth/auth_logs_labels.csv   ground truth per event (evaluation only)
  data/ground_truth/scenarios.json         ground truth per scenario: which email links
                                           to which login anomaly (scores incident
                                           correlation, and later builds email/QR fixtures)

Scenario kinds (this is what makes correlation measurable, not just detection):
  chain                  phishing QR email -> credentials harvested -> anomalous login
  phish_no_compromise    phishing QR email, user never compromised (must NOT correlate)
  benign_qr              harmless QR email (event ticket etc.), nothing else
  anomaly_only           anomalous login with no phishing email (must NOT correlate)

Anomaly types: impossible_travel, new_geo_new_device, odd_hours

Usage:
  python scripts/generate_logs.py --seed 42
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

IST = timezone(timedelta(hours=5, minutes=30))
UTC = timezone.utc
MAX_PLAUSIBLE_KMH = 900.0  # above this between two logins = "impossible travel"

# (country, lat, lon). Approximate city-centre coordinates: fine for simulation.
CITIES = {
    "Pune": ("IN", 18.52, 73.86),
    "Mumbai": ("IN", 19.08, 72.88),
    "Delhi": ("IN", 28.61, 77.21),
    "Bengaluru": ("IN", 12.97, 77.59),
    "Hyderabad": ("IN", 17.39, 78.49),
    "Chennai": ("IN", 13.08, 80.27),
    "Kolkata": ("IN", 22.57, 88.36),
    "Ahmedabad": ("IN", 23.02, 72.57),
    "Lagos": ("NG", 6.52, 3.38),
    "Moscow": ("RU", 55.76, 37.62),
    "Frankfurt": ("DE", 50.11, 8.68),
    "Singapore": ("SG", 1.35, 103.82),
    "Sao Paulo": ("BR", -23.55, -46.63),
}
INDIA = ["Pune", "Mumbai", "Delhi", "Bengaluru", "Hyderabad", "Chennai", "Kolkata", "Ahmedabad"]
HOME_CITIES = ["Pune", "Mumbai", "Delhi", "Bengaluru", "Hyderabad", "Chennai"]
FOREIGN = ["Lagos", "Moscow", "Frankfurt", "Singapore", "Sao Paulo"]
# RFC 5737 documentation ranges: guaranteed not to be real hosts.
TEST_NET = ["192.0.2.", "198.51.100.", "203.0.113."]


def haversine_km(city_a: str, city_b: str) -> float:
    _, lat1, lon1 = CITIES[city_a]
    _, lat2, lon2 = CITIES[city_b]
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi, dlam = p2 - p1, math.radians(lon2 - lon1)
    h = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlam / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(h))


@dataclass
class User:
    user_id: str
    home: str
    shift_start: float  # local (IST) hour, e.g. 9.5
    shift_end: float
    devices: list


def make_users(rng: random.Random, n: int) -> list:
    users = []
    for i in range(1, n + 1):
        start = rng.choice([8.0, 8.5, 9.0, 9.5, 10.0])
        users.append(
            User(
                user_id=f"u{i:03d}",
                home=rng.choice(HOME_CITIES),
                shift_start=start,
                shift_end=start + rng.choice([8.0, 8.5, 9.0]),
                devices=[f"u{i:03d}-laptop", f"u{i:03d}-phone"],
            )
        )
    return users


def mk_event(rng, ts, user_id, etype, city, device, anomalous=False, atype="", scenario=""):
    country, lat, lon = CITIES[city]
    return {
        "ts": ts.replace(microsecond=0),
        "user_id": user_id,
        "event_type": etype,
        "city": city,
        "country": country,
        "lat": lat,
        "lon": lon,
        "ip": rng.choice(TEST_NET) + str(rng.randint(1, 254)),
        "device_id": device,
        "is_anomalous": 1 if anomalous else 0,
        "anomaly_type": atype,
        "scenario_id": scenario,
    }


def gen_normal_for_user(rng, u: User, start: datetime, days: int, trip_prob: float) -> list:
    """Normal behaviour: logins in shift hours from home, plus an optional LEGIT
    business trip to another Indian city (a deliberate false-positive trap)."""
    trips = []
    if rng.random() < trip_prob and days > 10:
        s = rng.randint(3, days - 6)
        trips.append((s, s + rng.randint(2, 4), rng.choice([c for c in INDIA if c != u.home])))
    evs = []
    for d in range(days):
        day = start + timedelta(days=d)
        if day.weekday() >= 5 and rng.random() > 0.1:
            continue
        city = u.home
        for s, e, c in trips:
            if s <= d <= e:
                city = c
        for _ in range(rng.randint(1, 3)):
            ts = day + timedelta(hours=rng.uniform(u.shift_start, u.shift_end))
            dev = rng.choice(u.devices)
            if rng.random() < 0.03:  # a mistyped password shortly before success
                evs.append(mk_event(rng, ts - timedelta(seconds=rng.randint(30, 120)),
                                    u.user_id, "login_failure", city, dev))
            evs.append(mk_event(rng, ts, u.user_id, "login_success", city, dev))
    return evs


def prune_implausible(evs: list):
    """Make sure 'normal' data never contains impossible travel by accident."""
    evs.sort(key=lambda e: e["ts"])
    kept, dropped = [], 0
    for ev in evs:
        if kept:
            prev = kept[-1]
            hrs = (ev["ts"] - prev["ts"]).total_seconds() / 3600
            dist = haversine_km(prev["city"], ev["city"])
            if dist > 50 and (hrs <= 0 or dist / hrs > MAX_PLAUSIBLE_KMH):
                dropped += 1
                continue
        kept.append(ev)
    return kept, dropped


def iso(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def pick_weekday_index(rng, start, lo, hi) -> int:
    while True:
        di = rng.randint(lo, hi)
        if (start + timedelta(days=di)).weekday() < 5:
            return di


def build(args):
    rng = random.Random(args.seed)
    start = datetime.strptime(args.start, "%Y-%m-%d").replace(tzinfo=IST)
    users = make_users(rng, args.users)
    by_id = {u.user_id: u for u in users}

    events, dropped_total = [], 0
    for u in users:
        evs, d = prune_implausible(gen_normal_for_user(rng, u, start, args.days, args.trip_prob))
        events.extend(evs)
        dropped_total += d

    need = args.chains + args.phish_only + args.benign_qr + args.anomaly_only
    if need > len(users):
        raise SystemExit(f"Need at least {need} users for the requested scenarios (have {len(users)}).")
    pool = users[:]
    rng.shuffle(pool)

    scenarios, n_sc, n_mail = [], 0, 0

    def new_ids():
        nonlocal n_sc, n_mail
        n_sc += 1
        n_mail += 1
        return f"S{n_sc:03d}", f"m{n_mail:03d}"

    def email_time(u: User):
        di = pick_weekday_index(rng, start, int(args.days * 0.3), args.days - 3)
        day = start + timedelta(days=di)
        return day + timedelta(hours=rng.uniform(u.shift_start, u.shift_end - 3))

    def attacker_device():
        return f"ext-{rng.randint(1000, 9999)}"

    def make_attack(u: User, sid: str, atype: str, base_time: datetime):
        """Returns (list of event dicts, info dict). base_time = when attacker logs in."""
        evs, info = [], {"anomaly_type": atype}
        if atype == "impossible_travel":
            legit_at = base_time - timedelta(minutes=rng.randint(30, 90))
            evs.append(mk_event(rng, legit_at, u.user_id, "login_success", u.home,
                                rng.choice(u.devices), scenario=sid))  # legit, label = normal
            city = rng.choice(FOREIGN)
            hrs = (base_time - legit_at).total_seconds() / 3600
            info["implied_speed_kmh"] = round(haversine_km(u.home, city) / hrs)
            evs.append(mk_event(rng, base_time, u.user_id, "login_success", city,
                                attacker_device(), True, atype, sid))
        elif atype == "new_geo_new_device":
            city, dev = rng.choice(FOREIGN), attacker_device()
            for k in range(rng.randint(1, 3)):  # a few failed attempts first
                evs.append(mk_event(rng, base_time - timedelta(seconds=40 * (k + 1)),
                                    u.user_id, "login_failure", city, dev, True, atype, sid))
            evs.append(mk_event(rng, base_time, u.user_id, "login_success", city, dev, True, atype, sid))
        else:  # odd_hours: domestic proxy, 02:00-04:00 IST, unfamiliar device
            day = base_time.astimezone(IST).replace(hour=0, minute=0, second=0, microsecond=0)
            ts = day + timedelta(hours=rng.uniform(2.0, 4.0))
            city = rng.choice([c for c in INDIA if c != u.home])
            evs.append(mk_event(rng, ts, u.user_id, "login_success", city, attacker_device(), True, atype, sid))
        info["_events"] = evs
        return evs, info

    atypes = ["impossible_travel", "new_geo_new_device", "odd_hours"]

    for i in range(args.chains):
        u = pool.pop()
        sid, mid = new_ids()
        e_at = email_time(u)
        atype = atypes[i % len(atypes)]  # balanced across anomaly types
        if atype == "odd_hours":
            base = e_at + timedelta(days=1)
        else:
            base = e_at + timedelta(minutes=rng.randint(10, 120))
        evs, info = make_attack(u, sid, atype, base)
        events.extend(evs)
        scenarios.append({"scenario_id": sid, "kind": "chain", "user_id": u.user_id,
                          "email": {"email_id": mid, "kind": "phishing_qr", "received_at": iso(e_at)},
                          "attack": info, "expected_correlated_incident": True})

    for _ in range(args.phish_only):
        u = pool.pop()
        sid, mid = new_ids()
        scenarios.append({"scenario_id": sid, "kind": "phish_no_compromise", "user_id": u.user_id,
                          "email": {"email_id": mid, "kind": "phishing_qr", "received_at": iso(email_time(u))},
                          "attack": None, "expected_correlated_incident": False})

    for _ in range(args.benign_qr):
        u = pool.pop()
        sid, mid = new_ids()
        scenarios.append({"scenario_id": sid, "kind": "benign_qr", "user_id": u.user_id,
                          "email": {"email_id": mid, "kind": "benign_qr", "received_at": iso(email_time(u))},
                          "attack": None, "expected_correlated_incident": False})

    for i in range(args.anomaly_only):
        u = pool.pop()
        sid, _ = new_ids()
        n_mail -= 1  # no email in this scenario
        atype = atypes[i % len(atypes)]
        evs, info = make_attack(u, sid, atype, email_time(u))
        events.extend(evs)
        scenarios.append({"scenario_id": sid, "kind": "anomaly_only", "user_id": u.user_id,
                          "email": None, "attack": info, "expected_correlated_incident": False})

    events.sort(key=lambda e: e["ts"])
    for n, ev in enumerate(events, 1):
        ev["event_id"] = f"e{n:06d}"

    for sc in scenarios:  # replace event refs with ids
        if sc["attack"]:
            evs = sc["attack"].pop("_events")
            sc["attack"]["anomalous_event_ids"] = [e["event_id"] for e in evs if e["is_anomalous"]]
            sc["attack"]["first_anomalous_event_at"] = iso(min(e["ts"] for e in evs if e["is_anomalous"]))
    return events, scenarios, dropped_total


def write_outputs(events, scenarios, out: Path, truth: Path):
    out.mkdir(parents=True, exist_ok=True)
    truth.mkdir(parents=True, exist_ok=True)
    with open(out / "auth_logs.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["event_id", "timestamp_utc", "user_id", "event_type", "city", "country",
                    "lat", "lon", "ip", "device_id"])
        for e in events:
            w.writerow([e["event_id"], iso(e["ts"]), e["user_id"], e["event_type"], e["city"],
                        e["country"], e["lat"], e["lon"], e["ip"], e["device_id"]])
    with open(truth / "auth_logs_labels.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["event_id", "is_anomalous", "anomaly_type", "scenario_id"])
        for e in events:
            w.writerow([e["event_id"], e["is_anomalous"], e["anomaly_type"], e["scenario_id"]])
    with open(truth / "scenarios.json", "w") as f:
        json.dump(scenarios, f, indent=2)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--start", default="2026-11-01", help="first day, YYYY-MM-DD (IST)")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--users", type=int, default=60)
    p.add_argument("--chains", type=int, default=12)
    p.add_argument("--phish-only", dest="phish_only", type=int, default=6)
    p.add_argument("--benign-qr", dest="benign_qr", type=int, default=6)
    p.add_argument("--anomaly-only", dest="anomaly_only", type=int, default=6)
    p.add_argument("--trip-prob", dest="trip_prob", type=float, default=0.25,
                   help="share of users with a LEGIT trip to another city")
    p.add_argument("--out", default="data/samples", help="detector-visible logs")
    p.add_argument("--truth-out", dest="truth_out", default="data/ground_truth",
                   help="answer key (never read this from detector code)")
    args = p.parse_args()

    events, scenarios, dropped = build(args)
    write_outputs(events, scenarios, Path(args.out), Path(args.truth_out))
    n_anom = sum(e["is_anomalous"] for e in events)
    print(f"events: {len(events)} (anomalous: {n_anom}); scenarios: {len(scenarios)}; "
          f"normal events dropped for implausible travel: {dropped}")
    print(f"logs -> {args.out}/   answer key -> {args.truth_out}/")


if __name__ == "__main__":
    main()

# How the simulated authentication data is generated

Required by the problem statement: "document exactly how normal behaviour and
attack patterns were generated". Source: `scripts/generate_logs.py` (seeded, reproducible).

## Normal behaviour
- 60 synthetic users, each with a home city, a shift (about 8–9 h, starting 08:00–10:00 IST)
  and two known devices (laptop, phone).
- Weekdays: 1–3 successful logins per day at random times inside the shift, from the home
  city, on a known device. Weekends: logins on about 10% of days.
- About 3% of logins are preceded by one failed attempt (mistyped password).
- About 25% of users take a LEGIT 2–4 day trip to another Indian city. This is a deliberate
  false-positive trap: a new city alone must not be flagged as an attack.
- A plausibility pass removes any normal event that would imply travel faster than 900 km/h.

## Attack patterns (ground truth)
| Type | Pattern |
|---|---|
| impossible_travel | Legit home login, then a login from a foreign city 30–90 min later on an unknown device |
| new_geo_new_device | 1–3 failed logins then a success, from a foreign city on an unknown device |
| odd_hours | Login 02:00–04:00 IST from a different Indian city on an unknown device |

## Scenario kinds
chain (phishing QR email, then anomalous login, expected to correlate), phish_no_compromise,
benign_qr and anomaly_only (the last three must NOT produce a correlated incident).

## Files
- `data/samples/auth_logs.csv`: what the detector sees (no labels).
- `data/ground_truth/auth_logs_labels.csv` and `scenarios.json`: answer key, for evaluation only.

## Limitations
- City coordinates are approximate city centres.
- IPs come from the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24), so they carry no real geolocation. Location comes from the city field.
- Behaviour is rule-generated, so results on it do not prove real-world performance.

## Email and QR fixtures (scripts/make_fixtures.py)
- One .eml per email in scenarios.json: phishing_qr (urgent wording, spoofed-looking sender)
  and benign_qr (event ticket, menu, workshop). The QR image is either inline (HTML) or an attachment.
- About half of phishing QR codes point to a mock link shortener (sho.rt.test); the redirect is
  stored in data/samples/redirect_map.json and resolved offline.
- Every URL uses the reserved .test TLD (RFC 2606), so nothing can reach a real site.
- Limitations: QR images are clean computer-generated PNGs. Real quishing images can be
  blurred, rotated, photographed, or hidden; this test set does not cover that.

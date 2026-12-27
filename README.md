# QuishTrace (FZ-1) – Incursion 2027, Round 2

Unified threat detection across phishing emails, QR codes and authentication-log
anomalies, correlated into a single incident timeline.

> Status: scaffold. The synthetic log generator is done. Detection modules,
> correlation engine, API and dashboard are still to build.

## Layout
```
backend/app/modules/   one folder per detection step:
  ingestion, qr_extraction, phishing_detection, log_anomaly, correlation
backend/models/        trained classifier files
frontend/              dashboard
data/raw/              organizer-provided files, untouched
data/samples/          generated logs the detector reads
data/ground_truth/     answer key; evaluation code only, never detector code
scripts/               data generators
docs/                  documentation (incl. how the simulated data was generated)
```

## Generate simulated logs
```
python scripts/generate_logs.py --seed 42
```
Python 3.8+, no extra packages.

## Safety
All data is synthetic. No live URL is opened or scanned.

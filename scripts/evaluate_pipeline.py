#!/usr/bin/env python3
"""
End-to-end FZ-1 evaluation and baseline comparison script.

STRICT ISOLATION: Detector code under backend/app/ NEVER reads data/ground_truth/.
Only this evaluation script compares detector predictions against ground truth.

Reports:
  1. QR decoding & offline URL resolution accuracy
  2. Phishing email detection: Precision, Recall, FPR
     - QuishTrace (QR + lexical + content + UCI ML)
     - Baseline 1: Plain-text-only URL filter (no QR decoding)
  3. Auth-log anomaly detection: Precision, Recall, FPR (overall + per anomaly_type)
  4. Cross-channel incident correlation: Precision, Recall, FPR, Accuracy
     - QuishTrace Unified Correlator vs. Baseline 2 (uncorrelated siloed alerts)
  5. Correlation time-window sensitivity (6h / 12h / 24h / 48h)
  6. Alert-processing latency (total, avg, p95 per email and per log event)

Usage (repo root):
  python scripts/evaluate_pipeline.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.core.pipeline import QuishTracePipeline
from backend.app.modules.ingestion.eml_parser import parse_eml


def _prf(tp: int, fp: int, tn: int, fn: int) -> dict:
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    acc = (tp + tn) / (tp + fp + tn + fn) if (tp + fp + tn + fn) > 0 else 0.0
    return {
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "false_positive_rate": round(fpr, 4),
        "accuracy": round(acc, 4),
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


def _evaluate_binary(truth_map: dict[str, bool], pred_set: set[str]) -> dict:
    tp = fp = tn = fn = 0
    for item_id, is_pos in truth_map.items():
        pred_pos = item_id in pred_set
        if is_pos and pred_pos:
            tp += 1
        elif not is_pos and pred_pos:
            fp += 1
        elif not is_pos and not pred_pos:
            tn += 1
        else:
            fn += 1
    return _prf(tp, fp, tn, fn)


def main():
    email_dir = ROOT / "data" / "samples" / "emails"
    auth_csv = ROOT / "data" / "samples" / "auth_logs.csv"
    email_truth = json.loads((ROOT / "data" / "ground_truth" / "email_truth.json").read_text(encoding="utf-8"))
    scenarios = json.loads((ROOT / "data" / "ground_truth" / "scenarios.json").read_text(encoding="utf-8"))
    auth_labels = pd.read_csv(ROOT / "data" / "ground_truth" / "auth_logs_labels.csv")

    email_paths = sorted(email_dir.glob("*.eml"))
    pipe = QuishTracePipeline(window_hours=24.0)

    # Measure per-email latency distribution cleanly
    per_email_ms = []
    emails_out = []
    for p in email_paths:
        t0 = time.perf_counter()
        res = pipe.analyze_eml_path(p)
        per_email_ms.append((time.perf_counter() - t0) * 1000.0)
        emails_out.append(res)

    # Auth logs + full correlation
    auth_results, log_ms = pipe.analyze_auth_csv(auth_csv)
    t_corr = time.perf_counter()
    corr_out = pipe.correlator.correlate(emails_out, auth_results)
    corr_ms = (time.perf_counter() - t_corr) * 1000.0

    # 1. QR Decode & Resolution Accuracy
    email_by_id = {e["email_id"]: e for e in emails_out}
    qr_decoded_ok = 0
    qr_resolved_ok = 0
    for t in email_truth:
        e = email_by_id[t["email_id"]]
        if t["qr_url"] in e["qr_payloads"]:
            qr_decoded_ok += 1
            finals = [u["final_url"] for u in e["url_results"] if u["raw_url"] == t["qr_url"]]
            if t["final_url"] in finals:
                qr_resolved_ok += 1

    # 2. Phishing Email Detection vs Baseline 1 (plain-text URLs only, no QR)
    phish_truth = {t["email_id"]: (t["kind"] == "phishing_qr") for t in email_truth}
    full_phish_preds = {e["email_id"] for e in emails_out if e["is_phishing"]}

    baseline1_preds = set()
    for p in email_paths:
        parsed = parse_eml(p)
        b = pipe.phishing.baseline_text_urls_only(parsed.email_id, parsed.text_urls)
        if b["is_phishing"]:
            baseline1_preds.add(parsed.email_id)

    phish_full_metrics = _evaluate_binary(phish_truth, full_phish_preds)
    phish_base1_metrics = _evaluate_binary(phish_truth, baseline1_preds)

    # 3. Auth-Log Anomaly Detection
    auth_truth = {str(r["event_id"]): bool(r["is_anomalous"] == 1) for _, r in auth_labels.iterrows()}
    auth_pred_map = {a.event_id: a for a in auth_results}
    auth_preds = {a.event_id for a in auth_results if a.is_flagged}
    auth_metrics = _evaluate_binary(auth_truth, auth_preds)

    per_type_recall = {}
    for atype, grp in auth_labels[auth_labels["is_anomalous"] == 1].groupby("anomaly_type"):
        ids = [str(x) for x in grp["event_id"].tolist()]
        hit = sum(1 for eid in ids if eid in auth_preds)
        exact_type = sum(1 for eid in ids if eid in auth_pred_map and auth_pred_map[eid].flag_type == atype)
        in_all_types = sum(
            1
            for eid in ids
            if eid in auth_pred_map and atype in auth_pred_map[eid].details.get("all_flag_types", [])
        )
        per_type_recall[str(atype)] = {
            "total": len(ids),
            "detected": hit,
            "recall": round(hit / len(ids), 4) if ids else 0.0,
            "exact_primary_type": exact_type,
            "matched_in_all_types": in_all_types,
        }

    # 4. Incident Correlation vs Baseline 2 (uncorrelated siloed alerts)
    # Match each true scenario by email_id for chain/phish/benign, or by anomalous_event_ids for anomaly_only.
    incidents = corr_out["incidents"]
    inc_by_email = {inc.email_id: inc for inc in incidents}
    inc_auth_ids = {aid for inc in incidents for aid in inc.auth_event_ids}

    scen_tp = scen_fp = scen_tn = scen_fn = 0
    for sc in scenarios:
        expected = bool(sc["expected_correlated_incident"])
        if sc["email"] is not None:
            predicted = sc["email"]["email_id"] in inc_by_email
        else:
            atk_ids = set(sc["attack"]["anomalous_event_ids"]) if sc["attack"] else set()
            predicted = bool(atk_ids & inc_auth_ids)

        if expected and predicted:
            scen_tp += 1
        elif not expected and predicted:
            scen_fp += 1
        elif not expected and not predicted:
            scen_tn += 1
        else:
            scen_fn += 1
    corr_metrics = _prf(scen_tp, scen_fp, scen_tn, scen_fn)

    # 5. Correlation window sensitivity
    sensitivity = {}
    for wh in (6.0, 12.0, 24.0, 48.0):
        c_res = pipe.correlator.__class__(window_hours=wh).correlate(emails_out, auth_results)
        inc_e = {inc.email_id for inc in c_res["incidents"]}
        inc_a = {aid for inc in c_res["incidents"] for aid in inc.auth_event_ids}
        tp = fp = tn = fn = 0
        for sc in scenarios:
            exp = bool(sc["expected_correlated_incident"])
            if sc["email"] is not None:
                pred = sc["email"]["email_id"] in inc_e
            else:
                atk = set(sc["attack"]["anomalous_event_ids"]) if sc["attack"] else set()
                pred = bool(atk & inc_a)
            if exp and pred:
                tp += 1
            elif not exp and pred:
                fp += 1
            elif not exp and not pred:
                tn += 1
            else:
                fn += 1
        sensitivity[f"{int(wh)}h"] = {
            **_prf(tp, fp, tn, fn),
            "incidents_created": len(c_res["incidents"]),
        }

    # Check if UCI model metrics exist
    uci_path = ROOT / "backend" / "models" / "uci_metrics.json"
    uci_summary = json.loads(uci_path.read_text(encoding="utf-8")) if uci_path.exists() else None

    report = {
        "dataset": {
            "emails": len(email_paths),
            "auth_log_events": len(auth_results),
            "scenarios": len(scenarios),
            "note": "Synthetic offline fixtures (.test TLD). Separate from organizers' common labeled test set.",
        },
        "qr_extraction": {
            "decoded_correct": qr_decoded_ok,
            "resolved_correct": qr_resolved_ok,
            "total": len(email_truth),
            "decode_accuracy": round(qr_decoded_ok / len(email_truth), 4),
            "resolve_accuracy": round(qr_resolved_ok / len(email_truth), 4),
        },
        "phishing_classification": {
            "quishtrace_hybrid": phish_full_metrics,
            "baseline_1_text_urls_only": phish_base1_metrics,
        },
        "auth_log_anomaly_detection": {
            "overall": auth_metrics,
            "per_anomaly_type": per_type_recall,
        },
        "incident_correlation": {
            "quishtrace_correlated": corr_metrics,
            "baseline_2_siloed_uncorrelated": {
                "correlated_incidents_produced": 0,
                "siloed_alerts_emitted": corr_out["compression"]["total_siloed_alerts"],
            },
            "compression": corr_out["compression"],
        },
        "window_sensitivity": sensitivity,
        "latency_ms": {
            "email_total_ms": round(float(sum(per_email_ms)), 2),
            "email_median_ms": round(float(np.median(per_email_ms)), 2),
            "email_p95_ms": round(float(np.percentile(per_email_ms, 95)), 2),
            "log_batch_total_ms": round(log_ms, 2),
            "log_avg_per_event_ms": round(log_ms / len(auth_results), 4) if auth_results else 0.0,
            "correlation_total_ms": round(corr_ms, 2),
            "end_to_end_total_ms": round(float(sum(per_email_ms)) + log_ms + corr_ms, 2),
        },
        "uci_benchmark_ref": {
            "selected_model": uci_summary.get("selected_model") if uci_summary else None,
            "url_only_default": uci_summary.get("url_only_features") if uci_summary else None,
            "url_only_low_fpr": uci_summary.get("url_only_low_fpr_operating_point") if uci_summary else None,
            "all_30_upper_bound": uci_summary.get("all_30_features_not_usable_offline") if uci_summary else None,
        },
    }

    out_path = ROOT / "backend" / "models" / "evaluation_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Pretty summary printout
    print("=== QuishTrace (FZ-1) End-to-End Evaluation ===")
    print(f"QR Extraction:   decode={qr_decoded_ok}/{len(email_truth)}  resolve={qr_resolved_ok}/{len(email_truth)}")
    print("\nPhishing Email Classification:")
    print(
        f"  QuishTrace Hybrid:        P={phish_full_metrics['precision']:.4f}  "
        f"R={phish_full_metrics['recall']:.4f}  FPR={phish_full_metrics['false_positive_rate']:.4f}  "
        f"{phish_full_metrics['confusion']}"
    )
    print(
        f"  Baseline 1 (text-only):   P={phish_base1_metrics['precision']:.4f}  "
        f"R={phish_base1_metrics['recall']:.4f}  FPR={phish_base1_metrics['false_positive_rate']:.4f}  "
        f"{phish_base1_metrics['confusion']}"
    )
    print("\nAuth-Log Anomaly Detection:")
    print(
        f"  Overall ({len(auth_results)} logs):   P={auth_metrics['precision']:.4f}  "
        f"R={auth_metrics['recall']:.4f}  FPR={auth_metrics['false_positive_rate']:.4f}  "
        f"{auth_metrics['confusion']}"
    )
    for k, v in per_type_recall.items():
        print(
            f"    - {k:20s}: {v['detected']}/{v['total']} (recall={v['recall']:.4f}, "
            f"primary={v['exact_primary_type']}, any_flag={v['matched_in_all_types']})"
        )
    print("\nCross-Channel Incident Correlation (24h window):")
    print(
        f"  QuishTrace Correlator:    P={corr_metrics['precision']:.4f}  "
        f"R={corr_metrics['recall']:.4f}  FPR={corr_metrics['false_positive_rate']:.4f}  "
        f"Acc={corr_metrics['accuracy']:.4f}  {corr_metrics['confusion']}"
    )
    comp = corr_out["compression"]
    print(
        f"  Alert Compression:        {comp['alerts_merged_into_incidents']} chain alerts -> "
        f"{comp['correlated_incidents']} incidents (ratio {comp['chain_compression_ratio']}:1); "
        f"overall {comp['total_siloed_alerts']} -> {comp['total_output_items_after_correlation']} "
        f"(-{comp['overall_alert_reduction_pct']}%)"
    )
    print("\nWindow Sensitivity:")
    for wk, wv in sensitivity.items():
        print(
            f"  {wk:4s}: incidents={wv['incidents_created']:2d}  "
            f"P={wv['precision']:.4f}  R={wv['recall']:.4f}  FPR={wv['false_positive_rate']:.4f}  Acc={wv['accuracy']:.4f}"
        )
    lat = report["latency_ms"]
    print("\nLatency:")
    print(
        f"  Emails: total={lat['email_total_ms']}ms  median={lat['email_median_ms']}ms  p95={lat['email_p95_ms']}ms"
    )
    print(
        f"  Logs:   total={lat['log_batch_total_ms']}ms  avg/event={lat['log_avg_per_event_ms']}ms"
    )
    print(f"  Corr:   total={lat['correlation_total_ms']}ms  |  E2E total={lat['end_to_end_total_ms']}ms")
    print(f"\nSaved report to {out_path}")


if __name__ == "__main__":
    main()

"""
Evaluation harness.

Runs the triage pipeline over the full labelled dataset (without LLM calls —
uses a deterministic proxy for speed) and reports precision/recall metrics.

For a full LLM-backed evaluation pass, set USE_LLM=true in the environment.
The default fast mode uses the deterministic rules layer to simulate routing
decisions, letting you tune thresholds without burning API tokens.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from dotenv import load_dotenv

from src.ingestion import load_dataset
from src.rules import compute_alert_risk, is_sanctions_adjacent
from src.routing import route, CONFIDENCE_THRESHOLD, OFFICER_QUEUE
from src.schema import AlertRecord, ScoreResult
from evaluation.metrics import compute_metrics, print_metrics, plot_pr_curve

load_dotenv()


def _deterministic_score(record: AlertRecord) -> ScoreResult:
    """
    Proxy scorer for fast evaluation — no LLM call.

    Maps the deterministic risk level to severity and assigns a synthetic
    confidence based on the alert type weight and risk band.  This is NOT
    a replacement for the LLM scorer in production; it is used only to
    evaluate the routing logic across the full dataset cheaply.
    """
    from src.ingestion import ALERT_TYPE_WEIGHT
    risk = compute_alert_risk(record)

    severity_map = {"LOW": "LOW", "MEDIUM": "MEDIUM", "HIGH": "HIGH"}
    severity = severity_map[risk]

    # Confidence proxy: high for structuring/fan_in/cycle, lower for synthetic FP types
    base_confidence = {
        # Genuine AML patterns: these go to officer via mandatory rule anyway,
        # but high confidence reflects that the pattern is clear
        "structuring": 0.88,
        "fan_in": 0.87,
        "fan_out": 0.82,
        "cycle": 0.86,
        "layering": 0.85,
        "scatter_gather": 0.83,
        "gather_scatter": 0.83,
        # Non-AML-pattern FP types: HIGH confidence in LOW severity assessment
        # → routes to BATCH_REVIEW (these are clear false positives from simple rules)
        "high_value": 0.85,
        "rapid_transfer": 0.84,
        "dormant_account": 0.83,
        "round_amount": 0.82,
    }.get(record.alert_type.lower(), 0.78)

    # Sanctions-adjacent pushes confidence down (unusual signal → less certain)
    if record.sanctions_adjacent:
        base_confidence = min(base_confidence, 0.68)

    return ScoreResult(
        severity=severity,
        confidence=base_confidence,
        reasoning=f"Deterministic proxy: risk={risk}, type={record.alert_type}",
    )


def _predict(record: AlertRecord, use_llm: bool) -> tuple[str, str]:
    """Return (queue, routing_reason) for one alert."""
    if use_llm:
        from src.scoring import score as llm_score
        score = llm_score(record)
    else:
        score = _deterministic_score(record)

    return route(record, score)


def run_evaluation(data_dir: str = ".",
                   use_llm: bool | None = None,
                   fp_multiplier: int = 8) -> dict:
    """
    Run triage over the full dataset and output metrics.

    Returns a dict with precision, recall, f1, automation_rate, etc.
    """
    if use_llm is None:
        use_llm = os.getenv("USE_LLM", "false").lower() == "true"

    mode_label = "LLM scoring" if use_llm else "deterministic proxy (fast mode)"
    print(f"\nEvaluation mode: {mode_label}")
    print(f"Confidence threshold: {CONFIDENCE_THRESHOLD}")

    dataset = load_dataset(data_dir, fp_multiplier=fp_multiplier)
    print(f"Dataset: {len(dataset)} alerts  "
          f"({sum(1 for r in dataset if r.is_sar)} SAR, "
          f"{sum(1 for r in dataset if not r.is_sar)} non-SAR)\n")

    y_true: list[bool] = []
    y_pred: list[bool] = []   # True = escalated (OFFICER_QUEUE), False = cleared

    for record in dataset:
        queue_name, _ = _predict(record, use_llm)
        y_true.append(record.is_sar)
        y_pred.append(queue_name == OFFICER_QUEUE)

    metrics = compute_metrics(y_true, y_pred)
    print_metrics(metrics)

    # Precision-recall sweep across confidence thresholds
    threshold_results = _sweep_thresholds(dataset, use_llm)
    plot_pr_curve(threshold_results)

    # Persist results
    out_path = Path("evaluation/results.json")
    out_path.parent.mkdir(exist_ok=True)
    with open(out_path, "w") as f:
        json.dump({
            "metrics": metrics,
            "threshold": CONFIDENCE_THRESHOLD,
            "mode": mode_label,
            "dataset_size": len(dataset),
            "sar_count": sum(y_true),
            "threshold_sweep": threshold_results,
        }, f, indent=2)
    print(f"\nResults saved to {out_path}")

    return metrics


def _sweep_thresholds(dataset: list[AlertRecord],
                      use_llm: bool) -> list[dict]:
    """
    Compute precision and recall at multiple confidence thresholds.
    Returns a list of dicts for plotting.
    """
    import src.routing as routing_module

    original_threshold = routing_module.CONFIDENCE_THRESHOLD
    results = []

    # Pre-score all records once
    scores = [_deterministic_score(r) for r in dataset] if not use_llm else None

    for threshold in [i / 20 for i in range(5, 20)]:  # 0.25 to 0.95
        routing_module.CONFIDENCE_THRESHOLD = threshold
        y_true = [r.is_sar for r in dataset]
        y_pred = []
        for i, record in enumerate(dataset):
            score = scores[i] if scores else _deterministic_score(record)
            q, _ = route(record, score)
            y_pred.append(q == OFFICER_QUEUE)

        m = compute_metrics(y_true, y_pred)
        results.append({
            "threshold": threshold,
            "precision": m["precision"],
            "recall": m["recall"],
            "automation_rate": m["automation_rate"],
        })

    routing_module.CONFIDENCE_THRESHOLD = original_threshold
    return results

"""Write triage results to JSONL review queues."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from src.schema import TriageResult

_OUTPUT_DIR = Path("output")


def _ensure_output_dir() -> None:
    _OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def write(result: TriageResult) -> None:
    """Append one TriageResult to the appropriate JSONL queue file."""
    _ensure_output_dir()

    filename = (
        "officer_queue.jsonl" if result.queue == "OFFICER_QUEUE"
        else "batch_review.jsonl"
    )
    record = {
        "alert_id": result.alert.alert_id,
        "alert_type": result.alert.alert_type,
        "total_amount": result.alert.total_amount,
        "tx_count": result.alert.tx_count,
        "sender_country": result.alert.sender_country,
        "receiver_country": result.alert.receiver_country,
        "customer_risk_band": result.alert.customer_risk_band,
        "geography_risk": result.alert.geography_risk,
        "sanctions_adjacent": result.alert.sanctions_adjacent,
        "severity": result.score.severity,
        "confidence": round(result.score.confidence, 4),
        "severity_reasoning": result.score.reasoning,
        "queue": result.queue,
        "routing_reason": result.routing_reason,
        "recommended_action": result.recommended_action,
        "rationale": result.rationale,
        "triggering_factors": result.triggering_factors,
        "investigator_checklist": result.investigator_checklist,
        "audit_timestamp": result.audit_timestamp,
    }

    with open(_OUTPUT_DIR / filename, "a") as f:
        f.write(json.dumps(record) + "\n")


def clear_queues() -> None:
    """Remove existing queue files before a fresh run."""
    _ensure_output_dir()
    for name in ("officer_queue.jsonl", "batch_review.jsonl"):
        path = _OUTPUT_DIR / name
        if path.exists():
            path.unlink()

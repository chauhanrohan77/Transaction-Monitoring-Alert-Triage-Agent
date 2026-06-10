"""
Confidence × risk routing matrix.

Pure function — no LLM, no I/O.  Every routing decision is reproducible
and traceable to a named rule, satisfying audit requirements.
"""

from __future__ import annotations

import os
from dotenv import load_dotenv

from src.schema import AlertRecord, ScoreResult
from src.rules import is_mandatory_escalation_type

load_dotenv()

CONFIDENCE_THRESHOLD: float = float(os.getenv("AML_CONFIDENCE_THRESHOLD", "0.75"))

OFFICER_QUEUE = "OFFICER_QUEUE"
BATCH_REVIEW = "BATCH_REVIEW"


def route(record: AlertRecord, score: ScoreResult) -> tuple[str, str]:
    """
    Return (queue_name, routing_reason).

    Routing matrix (extended from PRD §5):
    ┌────────────┬──────────────────────────┬──────────────────────────────────────┐
    │ Confidence │ Risk                     │ Action                               │
    ├────────────┼──────────────────────────┼──────────────────────────────────────┤
    │ Any        │ Sanctions-adjacent       │ Always → OFFICER_QUEUE (hard rule)   │
    │ Any        │ Mandatory pattern type   │ Always → OFFICER_QUEUE (hard rule)   │
    │ Low (<thr) │ Any                      │ OFFICER_QUEUE (insufficient signal)  │
    │ High       │ HIGH                     │ OFFICER_QUEUE (draft escalation)     │
    │ High       │ MEDIUM + HIGH customer   │ OFFICER_QUEUE (elevated customer)    │
    │ High       │ MEDIUM + threshold breach│ OFFICER_QUEUE (threshold + pattern)  │
    │ High       │ LOW / MEDIUM             │ BATCH_REVIEW (likely false positive) │
    └────────────┴──────────────────────────┴──────────────────────────────────────┘
    """
    # Sanctions override — always escalates regardless of model output
    if record.sanctions_adjacent:
        return OFFICER_QUEUE, "sanctions_adjacent"

    # Pattern-based mandatory escalation: fan_in, cycle, structuring, etc. are
    # definitionally suspicious AML patterns and must always reach an officer.
    # Amount thresholds cannot substitute for pattern-based escalation because
    # structuring specifically involves sub-threshold amounts to avoid detection.
    if is_mandatory_escalation_type(record):
        return OFFICER_QUEUE, "mandatory_aml_pattern"

    if score.confidence < CONFIDENCE_THRESHOLD:
        return OFFICER_QUEUE, "low_confidence"

    if score.severity == "HIGH":
        return OFFICER_QUEUE, "high_severity"

    if score.severity == "MEDIUM" and record.customer_risk_band == "HIGH":
        return OFFICER_QUEUE, "medium_severity_high_risk_customer"

    # High-value threshold breach with medium severity warrants officer review
    if record.amount_threshold_breach and score.severity == "MEDIUM":
        return OFFICER_QUEUE, "threshold_breach_medium_severity"

    return BATCH_REVIEW, "likely_false_positive"

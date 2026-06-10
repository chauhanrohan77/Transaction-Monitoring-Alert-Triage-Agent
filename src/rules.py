"""
Deterministic screening layer.

All compliance rules live here as plain Python constants and functions —
never probabilistic, always auditable and reproducible.
"""

from __future__ import annotations

from src.schema import AlertRecord
from src.ingestion import (
    GEOGRAPHY_RISK_TABLE,
    SANCTIONS_COUNTRIES,
    ALERT_TYPE_WEIGHT,
)

HIGH_VALUE_THRESHOLD = 15.0   # overridden by env AML_HIGH_VALUE_THRESHOLD at load time

# Alert types that are definitionally suspicious AML patterns.
# These always warrant officer review regardless of scoring — compliance logic
# must never rely solely on amount thresholds for pattern-based detections.
MANDATORY_ESCALATION_TYPES: frozenset[str] = frozenset({
    "fan_in", "cycle", "structuring", "layering",
    "gather_scatter", "scatter_gather",
})

_RISK_SCORE: dict[str, int] = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
_RISK_LABEL: list[str] = ["LOW", "MEDIUM", "HIGH"]


def compute_alert_risk(record: AlertRecord) -> str:
    """
    Combine amount threshold, alert type weight, geography risk, and customer
    risk band into a single LOW / MEDIUM / HIGH risk label.

    This is the auditable risk computation that governs routing — no LLM involved.
    """
    score = 0

    if record.amount_threshold_breach:
        score += 2

    score += ALERT_TYPE_WEIGHT.get(record.alert_type.lower(), 1)

    geo_score = max(
        _RISK_SCORE.get(_geography_risk_for(record.sender_country), 0),
        _RISK_SCORE.get(_geography_risk_for(record.receiver_country), 0),
    )
    score += geo_score

    score += _RISK_SCORE.get(record.customer_risk_band, 0)

    if record.sanctions_adjacent:
        score += 3  # guaranteed HIGH

    if score <= 1:
        return "LOW"
    if score <= 4:
        return "MEDIUM"
    return "HIGH"


def is_sanctions_adjacent(record: AlertRecord) -> bool:
    """Return True if either party is in a sanctioned jurisdiction."""
    return (
        record.sender_country in SANCTIONS_COUNTRIES
        or record.receiver_country in SANCTIONS_COUNTRIES
    )


def get_alert_type_weight(alert_type: str) -> int:
    return ALERT_TYPE_WEIGHT.get(alert_type.lower(), 1)


def _geography_risk_for(country: str) -> str:
    return GEOGRAPHY_RISK_TABLE.get(country, "MEDIUM")


def is_mandatory_escalation_type(record: AlertRecord) -> bool:
    """Return True if the alert type is a known AML pattern that must always be reviewed."""
    return record.alert_type.lower() in MANDATORY_ESCALATION_TYPES


def screening_flags(record: AlertRecord) -> dict:
    """Return a dict of all deterministic flags for inclusion in the audit trail."""
    return {
        "amount_threshold_breach": record.amount_threshold_breach,
        "alert_type": record.alert_type,
        "alert_type_weight": get_alert_type_weight(record.alert_type),
        "sender_country": record.sender_country,
        "receiver_country": record.receiver_country,
        "sender_geography_risk": _geography_risk_for(record.sender_country),
        "receiver_geography_risk": _geography_risk_for(record.receiver_country),
        "customer_risk_band": record.customer_risk_band,
        "sanctions_adjacent": is_sanctions_adjacent(record),
        "mandatory_escalation_type": is_mandatory_escalation_type(record),
        "computed_risk": compute_alert_risk(record),
    }

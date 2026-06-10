from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class AlertRecord:
    alert_id: str
    transaction_ids: list[str]
    alert_type: str          # fan_in, cycle, structuring, high_value, rapid_transfer
    total_amount: float
    max_amount: float
    tx_count: int
    timestamp: int           # simulation step
    originator_accounts: list[str]
    destination_accounts: list[str]
    sender_country: str
    receiver_country: str
    account_type: str        # I=individual, B=business
    customer_risk_band: str  # LOW, MEDIUM, HIGH
    geography_risk: str      # LOW, MEDIUM, HIGH
    sanctions_adjacent: bool
    amount_threshold_breach: bool
    is_sar: bool             # ground truth label

    def as_context_block(self) -> str:
        """Return a compact text block for LLM prompts."""
        return (
            f"Alert ID: {self.alert_id}\n"
            f"Type: {self.alert_type}\n"
            f"Transactions: {self.tx_count} (total AED {self.total_amount:.2f}, "
            f"max single AED {self.max_amount:.2f})\n"
            f"Originator(s): {', '.join(self.originator_accounts[:3])}"
            + (" ..." if len(self.originator_accounts) > 3 else "") + "\n"
            f"Destination(s): {', '.join(self.destination_accounts[:3])}"
            + (" ..." if len(self.destination_accounts) > 3 else "") + "\n"
            f"Sender country: {self.sender_country} | Receiver country: {self.receiver_country}\n"
            f"Account type: {self.account_type} | Customer risk band: {self.customer_risk_band}\n"
            f"Geography risk: {self.geography_risk} | Sanctions-adjacent: {self.sanctions_adjacent}\n"
            f"Amount threshold breach (>{self.max_amount:.2f}): {self.amount_threshold_breach}"
        )


@dataclass
class ScoreResult:
    severity: str       # LOW, MEDIUM, HIGH
    confidence: float   # 0.0–1.0
    reasoning: str


@dataclass
class TriageResult:
    alert: AlertRecord
    score: ScoreResult
    queue: str          # OFFICER_QUEUE or BATCH_REVIEW
    routing_reason: str
    recommended_action: str   # CLOSE_FALSE_POSITIVE, KEEP_MONITORING, ESCALATE_TO_SAR
    rationale: str
    triggering_factors: list[str]
    investigator_checklist: list[str]
    audit_timestamp: str

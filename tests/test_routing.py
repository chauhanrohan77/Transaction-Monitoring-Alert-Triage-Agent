"""Unit tests for the routing logic — every cell of the PRD routing matrix."""

import pytest
from src.schema import AlertRecord, ScoreResult
from src.routing import route, OFFICER_QUEUE, BATCH_REVIEW


def _make_alert(**kwargs) -> AlertRecord:
    defaults = dict(
        alert_id="TEST_001",
        transaction_ids=["TX_1"],
        alert_type="high_value",   # non-pattern type so other routing rules fire
        total_amount=10.0,
        max_amount=10.0,
        tx_count=2,
        timestamp=0,
        originator_accounts=["A1"],
        destination_accounts=["A2"],
        sender_country="US",
        receiver_country="US",
        account_type="I",
        customer_risk_band="LOW",
        geography_risk="LOW",
        sanctions_adjacent=False,
        amount_threshold_breach=False,
        is_sar=False,
    )
    defaults.update(kwargs)
    return AlertRecord(**defaults)


def _score(severity="LOW", confidence=0.90, reasoning="test") -> ScoreResult:
    return ScoreResult(severity=severity, confidence=confidence, reasoning=reasoning)


class TestMandatoryPatternOverride:
    """Known AML patterns always route to officer regardless of score."""

    def test_fan_in_always_officer(self):
        alert = _make_alert(alert_type="fan_in", sanctions_adjacent=False)
        q, reason = route(alert, _score("LOW", 0.99))
        assert q == OFFICER_QUEUE
        assert reason == "mandatory_aml_pattern"

    def test_cycle_always_officer(self):
        alert = _make_alert(alert_type="cycle", sanctions_adjacent=False)
        q, reason = route(alert, _score("LOW", 0.99))
        assert q == OFFICER_QUEUE
        assert reason == "mandatory_aml_pattern"

    def test_structuring_always_officer(self):
        alert = _make_alert(alert_type="structuring", sanctions_adjacent=False)
        q, reason = route(alert, _score("LOW", 0.50))
        assert q == OFFICER_QUEUE
        assert reason == "mandatory_aml_pattern"

    def test_non_pattern_type_not_triggered(self):
        alert = _make_alert(alert_type="high_value", sanctions_adjacent=False,
                            amount_threshold_breach=False, customer_risk_band="LOW")
        q, _ = route(alert, _score("LOW", 0.99))
        assert q == BATCH_REVIEW


class TestSanctionsOverride:
    """Sanctions-adjacent always routes to officer regardless of everything else."""

    def test_sanctions_high_confidence_high_severity_officer(self):
        alert = _make_alert(sanctions_adjacent=True, sender_country="IR")
        q, reason = route(alert, _score("HIGH", 0.99))
        assert q == OFFICER_QUEUE
        assert reason == "sanctions_adjacent"

    def test_sanctions_high_confidence_low_severity_still_officer(self):
        alert = _make_alert(sanctions_adjacent=True, sender_country="KP")
        q, reason = route(alert, _score("LOW", 0.95))
        assert q == OFFICER_QUEUE
        assert reason == "sanctions_adjacent"

    def test_sanctions_low_confidence_officer(self):
        alert = _make_alert(sanctions_adjacent=True)
        q, reason = route(alert, _score("LOW", 0.40))
        assert q == OFFICER_QUEUE
        assert reason == "sanctions_adjacent"


class TestLowConfidence:
    """Low confidence always routes to officer."""

    def test_below_threshold_any_severity_officer(self):
        for severity in ("LOW", "MEDIUM", "HIGH"):
            alert = _make_alert(sanctions_adjacent=False)
            q, reason = route(alert, _score(severity, 0.50))
            assert q == OFFICER_QUEUE, f"Expected officer for severity={severity} at low confidence"
            assert reason == "low_confidence"

    def test_exactly_at_threshold_does_not_trigger_low_confidence(self):
        from src.routing import CONFIDENCE_THRESHOLD
        alert = _make_alert(sanctions_adjacent=False)
        # Exactly AT threshold should NOT trigger low_confidence rule
        q, _ = route(alert, _score("LOW", CONFIDENCE_THRESHOLD))
        assert q == BATCH_REVIEW


class TestHighSeverity:
    """High severity + high confidence → officer."""

    def test_high_severity_high_confidence_officer(self):
        alert = _make_alert(sanctions_adjacent=False)
        q, reason = route(alert, _score("HIGH", 0.90))
        assert q == OFFICER_QUEUE
        assert reason == "high_severity"


class TestMediumSeverity:
    """Medium severity routing depends on customer risk band."""

    def test_medium_severity_low_risk_customer_batch(self):
        alert = _make_alert(customer_risk_band="LOW", sanctions_adjacent=False,
                            amount_threshold_breach=False)
        q, _ = route(alert, _score("MEDIUM", 0.90))
        assert q == BATCH_REVIEW

    def test_medium_severity_high_risk_customer_officer(self):
        alert = _make_alert(customer_risk_band="HIGH", sanctions_adjacent=False)
        q, reason = route(alert, _score("MEDIUM", 0.90))
        assert q == OFFICER_QUEUE
        assert reason == "medium_severity_high_risk_customer"

    def test_medium_severity_threshold_breach_officer(self):
        alert = _make_alert(amount_threshold_breach=True, customer_risk_band="LOW",
                            sanctions_adjacent=False)
        q, reason = route(alert, _score("MEDIUM", 0.90))
        assert q == OFFICER_QUEUE
        assert reason == "threshold_breach_medium_severity"


class TestLowSeverity:
    """Low severity + high confidence → batch review."""

    def test_low_severity_high_confidence_batch(self):
        alert = _make_alert(sanctions_adjacent=False, customer_risk_band="LOW",
                            amount_threshold_breach=False)
        q, reason = route(alert, _score("LOW", 0.90))
        assert q == BATCH_REVIEW
        assert reason == "likely_false_positive"

    def test_low_severity_medium_risk_customer_batch(self):
        alert = _make_alert(customer_risk_band="MEDIUM", sanctions_adjacent=False,
                            amount_threshold_breach=False)
        q, _ = route(alert, _score("LOW", 0.90))
        assert q == BATCH_REVIEW

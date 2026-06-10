"""Unit tests for the deterministic rules layer."""

import pytest
from src.schema import AlertRecord
from src.rules import compute_alert_risk, is_sanctions_adjacent, screening_flags


def _make_alert(**kwargs) -> AlertRecord:
    defaults = dict(
        alert_id="TEST_001",
        transaction_ids=["TX_1"],
        alert_type="fan_in",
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


class TestComputeAlertRisk:
    def test_all_low_flags_returns_low(self):
        alert = _make_alert(
            alert_type="high_value",
            customer_risk_band="LOW",
            sender_country="US",
            receiver_country="US",
            amount_threshold_breach=False,
            sanctions_adjacent=False,
        )
        assert compute_alert_risk(alert) == "LOW"

    def test_structuring_alert_type_raises_score(self):
        alert = _make_alert(alert_type="structuring")
        # structuring weight=3, no other factors → score=3 → MEDIUM
        assert compute_alert_risk(alert) in ("MEDIUM", "HIGH")

    def test_amount_threshold_breach_raises_score(self):
        alert = _make_alert(amount_threshold_breach=True)
        # breach adds 2, fan_in adds 2 → score=4 → MEDIUM
        risk = compute_alert_risk(alert)
        assert risk in ("MEDIUM", "HIGH")

    def test_high_customer_risk_band_raises_score(self):
        alert = _make_alert(customer_risk_band="HIGH")
        risk = compute_alert_risk(alert)
        assert risk in ("MEDIUM", "HIGH")

    def test_sanctions_adjacent_always_high(self):
        alert = _make_alert(
            sanctions_adjacent=True,
            sender_country="IR",
            receiver_country="US",
        )
        assert compute_alert_risk(alert) == "HIGH"

    def test_high_risk_country_raises_score(self):
        alert = _make_alert(sender_country="NG", receiver_country="US")
        risk = compute_alert_risk(alert)
        assert risk in ("MEDIUM", "HIGH")

    def test_all_high_flags_returns_high(self):
        alert = _make_alert(
            alert_type="structuring",
            customer_risk_band="HIGH",
            sender_country="IR",
            receiver_country="KP",
            amount_threshold_breach=True,
            sanctions_adjacent=True,
        )
        assert compute_alert_risk(alert) == "HIGH"


class TestIsSanctionsAdjacent:
    def test_clean_countries_false(self):
        alert = _make_alert(sender_country="US", receiver_country="GB")
        assert is_sanctions_adjacent(alert) is False

    def test_iran_sender_true(self):
        alert = _make_alert(sender_country="IR", receiver_country="US")
        assert is_sanctions_adjacent(alert) is True

    def test_dprk_receiver_true(self):
        alert = _make_alert(sender_country="US", receiver_country="KP")
        assert is_sanctions_adjacent(alert) is True

    def test_syria_either_side_true(self):
        assert is_sanctions_adjacent(_make_alert(sender_country="SY")) is True
        assert is_sanctions_adjacent(_make_alert(receiver_country="SY")) is True

    def test_uae_not_sanctioned(self):
        alert = _make_alert(sender_country="AE", receiver_country="IN")
        assert is_sanctions_adjacent(alert) is False


class TestScreeningFlags:
    def test_returns_all_required_keys(self):
        alert = _make_alert()
        flags = screening_flags(alert)
        required = {
            "amount_threshold_breach", "alert_type", "alert_type_weight",
            "sender_country", "receiver_country", "sender_geography_risk",
            "receiver_geography_risk", "customer_risk_band",
            "sanctions_adjacent", "computed_risk",
        }
        assert required.issubset(flags.keys())

    def test_sanctions_flag_propagates(self):
        alert = _make_alert(sender_country="IR", receiver_country="US",
                            sanctions_adjacent=True)
        flags = screening_flags(alert)
        assert flags["sanctions_adjacent"] is True
        assert flags["computed_risk"] == "HIGH"

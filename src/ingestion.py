"""Load IBM AMLSim CSVs, enrich each alert, and synthesise false-positive alerts."""

from __future__ import annotations

import csv
import hashlib
import os
import random
from collections import defaultdict
from pathlib import Path
from typing import Optional

from src.schema import AlertRecord

# ---------------------------------------------------------------------------
# Geography enrichment tables
# ---------------------------------------------------------------------------

# Synthetic country assignments: most accounts stay domestic (US),
# a fraction are assigned cross-border jurisdictions via account-ID hash.
_COUNTRY_BUCKETS: list[tuple[range, str]] = [
    (range(0, 55),   "US"),   # 55% domestic
    (range(55, 70),  "GB"),   # 15% UK
    (range(70, 80),  "AE"),   # 10% UAE
    (range(80, 87),  "IN"),   # 7%  India
    (range(87, 92),  "NG"),   # 5%  Nigeria
    (range(92, 96),  "IR"),   # 4%  Iran  (sanctions)
    (range(96, 98),  "KP"),   # 2%  DPRK  (sanctions)
    (range(98, 100), "SY"),   # 2%  Syria (sanctions)
]

GEOGRAPHY_RISK_TABLE: dict[str, str] = {
    "US": "LOW",  "GB": "LOW",  "DE": "LOW",  "FR": "LOW",
    "AE": "MEDIUM", "IN": "MEDIUM", "CN": "MEDIUM", "MX": "MEDIUM",
    "NG": "HIGH", "PK": "HIGH", "RU": "HIGH", "VN": "HIGH",
    "IR": "HIGH", "KP": "HIGH", "SY": "HIGH",
}

SANCTIONS_COUNTRIES: frozenset[str] = frozenset({"IR", "KP", "SY", "CU", "SD"})

# Alert-type severity weights used by rules layer
ALERT_TYPE_WEIGHT: dict[str, int] = {
    "structuring": 3,
    "fan_in": 2,
    "fan_out": 2,
    "cycle": 2,
    "layering": 2,
    "scatter_gather": 2,
    "gather_scatter": 2,
    "high_value": 1,
    "rapid_transfer": 1,
    "dormant_account": 1,
    "round_amount": 1,
}


def _synthetic_country(account_id: str) -> str:
    """Deterministically assign a synthetic country to an account via ID hash."""
    h = int(hashlib.md5(account_id.encode()).hexdigest(), 16) % 100
    for bucket, country in _COUNTRY_BUCKETS:
        if h in bucket:
            return country
    return "US"


def _geography_risk(country: str) -> str:
    return GEOGRAPHY_RISK_TABLE.get(country, "MEDIUM")


def _is_sanctions_adjacent(sender_country: str, receiver_country: str) -> bool:
    return sender_country in SANCTIONS_COUNTRIES or receiver_country in SANCTIONS_COUNTRIES


def _customer_risk_band(account_ids: list[str], alert_counts: dict[str, int]) -> str:
    max_count = max((alert_counts.get(aid, 0) for aid in account_ids), default=0)
    if max_count > 5:
        return "HIGH"
    if max_count > 1:
        return "MEDIUM"
    return "LOW"


def _account_type(account_id: str, accounts: dict[str, dict]) -> str:
    return accounts.get(account_id, {}).get("ACCOUNT_TYPE", "I")


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------

def load_accounts(data_dir: str | Path) -> dict[str, dict]:
    path = Path(data_dir) / "accounts.csv"
    return {r["ACCOUNT_ID"]: r for r in csv.DictReader(open(path))}


def _build_alert_account_counts(alert_rows: list[dict]) -> dict[str, int]:
    """Count how many distinct alerts each account ID appears in."""
    account_alerts: dict[str, set] = defaultdict(set)
    for row in alert_rows:
        for field in ("SENDER_ACCOUNT_ID", "RECEIVER_ACCOUNT_ID"):
            account_alerts[row[field]].add(row["ALERT_ID"])
    return {acc: len(alerts) for acc, alerts in account_alerts.items()}


def _rows_to_alert(alert_id: str, rows: list[dict], accounts: dict[str, dict],
                   alert_counts: dict[str, int], is_sar: bool,
                   high_value_threshold: float) -> AlertRecord:
    amounts = [float(r["TX_AMOUNT"]) for r in rows]
    total = sum(amounts)
    max_amt = max(amounts)
    tx_ids = [r["TX_ID"] for r in rows]
    senders = list(dict.fromkeys(r["SENDER_ACCOUNT_ID"] for r in rows))
    receivers = list(dict.fromkeys(r["RECEIVER_ACCOUNT_ID"] for r in rows))
    alert_type = rows[0]["ALERT_TYPE"]
    timestamp = int(rows[0]["TIMESTAMP"])

    # Use actual country from accounts.csv if present; otherwise synthesise
    sender_country = accounts.get(senders[0], {}).get("COUNTRY") or _synthetic_country(senders[0])
    receiver_country = accounts.get(receivers[0], {}).get("COUNTRY") or _synthetic_country(receivers[0])

    # Override a fraction of accounts with synthetic cross-border geography
    # so the dataset has meaningful geography-risk variation
    if sender_country == "US":
        sender_country = _synthetic_country(senders[0])
    if receiver_country == "US":
        receiver_country = _synthetic_country(receivers[0])

    acct_type = _account_type(senders[0], accounts)

    return AlertRecord(
        alert_id=alert_id,
        transaction_ids=tx_ids,
        alert_type=alert_type,
        total_amount=total,
        max_amount=max_amt,
        tx_count=len(rows),
        timestamp=timestamp,
        originator_accounts=senders,
        destination_accounts=receivers,
        sender_country=sender_country,
        receiver_country=receiver_country,
        account_type=acct_type,
        customer_risk_band=_customer_risk_band(senders + receivers, alert_counts),
        geography_risk=_geography_risk(max(
            [sender_country, receiver_country],
            key=lambda c: {"LOW": 0, "MEDIUM": 1, "HIGH": 2}.get(_geography_risk(c), 0)
        )),
        sanctions_adjacent=_is_sanctions_adjacent(sender_country, receiver_country),
        amount_threshold_breach=(max_amt >= high_value_threshold),
        is_sar=is_sar,
    )


def load_genuine_alerts(data_dir: str | Path, accounts: dict[str, dict],
                        high_value_threshold: float) -> list[AlertRecord]:
    """Load and group alerts.csv into per-alert AlertRecord objects (all IS_SAR=True)."""
    path = Path(data_dir) / "alerts.csv"
    rows = list(csv.DictReader(open(path)))
    alert_counts = _build_alert_account_counts(rows)

    groups: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        groups[row["ALERT_ID"]].append(row)

    return [
        _rows_to_alert(aid, grp, accounts, alert_counts, True, high_value_threshold)
        for aid, grp in groups.items()
    ]


def generate_fp_alerts(data_dir: str | Path, accounts: dict[str, dict],
                       genuine_alerts: list[AlertRecord],
                       high_value_threshold: float,
                       fp_multiplier: int = 8,
                       seed: int = 42) -> list[AlertRecord]:
    """
    Sample non-fraud transactions from transactions.csv and package them as
    synthetic false-positive alerts.  Returns fp_multiplier × len(genuine_alerts)
    records labelled IS_SAR=False, simulating realistic alert fatigue.
    """
    rng = random.Random(seed)
    path = Path(data_dir) / "transactions.csv"

    # Read non-fraud transactions; skip those already in an alert
    genuine_tx_ids: set[str] = {tid for a in genuine_alerts for tid in a.transaction_ids}
    candidates: list[dict] = []
    with open(path) as f:
        for row in csv.DictReader(f):
            if row["IS_FRAUD"] == "True":
                continue
            if row["TX_ID"] in genuine_tx_ids:
                continue
            if float(row["TX_AMOUNT"]) > 2.0:  # exclude near-zero transactions
                candidates.append(row)

    rng.shuffle(candidates)
    target_count = fp_multiplier * len(genuine_alerts)
    # Build fake alert_counts for FP records (all zeros → LOW risk band)
    fp_alert_counts: dict[str, int] = {}

    fp_records: list[AlertRecord] = []
    # Non-AML-pattern rule triggers that generate false positives in practice:
    # velocity rules, round-amount rules, dormant-account rules, threshold rules.
    # Deliberately excludes fan_in/cycle/structuring/layering which are definitionally
    # suspicious and handled by mandatory escalation in the rules layer.
    fp_types = ["high_value", "rapid_transfer", "dormant_account", "round_amount"]
    chunk = max(1, len(candidates) // target_count)

    for i in range(min(target_count, len(candidates))):
        row = candidates[i * chunk % len(candidates)]
        alert_type = fp_types[i % len(fp_types)]
        fake_row = dict(row, ALERT_TYPE=alert_type, IS_FRAUD="False")
        fake_id = f"FP_{i:05d}"
        record = _rows_to_alert(fake_id, [fake_row], accounts, fp_alert_counts, False, high_value_threshold)
        fp_records.append(record)

    return fp_records


def load_dataset(data_dir: str | Path = ".",
                 high_value_threshold: Optional[float] = None,
                 fp_multiplier: int = 8,
                 seed: int = 42) -> list[AlertRecord]:
    """Return a mixed, labelled list of AlertRecord objects for triage and evaluation."""
    from dotenv import load_dotenv
    load_dotenv()

    if high_value_threshold is None:
        high_value_threshold = float(os.getenv("AML_HIGH_VALUE_THRESHOLD", "15.0"))

    accounts = load_accounts(data_dir)
    genuine = load_genuine_alerts(data_dir, accounts, high_value_threshold)
    fp = generate_fp_alerts(data_dir, accounts, genuine, high_value_threshold,
                            fp_multiplier=fp_multiplier, seed=seed)

    combined = genuine + fp
    rng = random.Random(seed)
    rng.shuffle(combined)
    return combined

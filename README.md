# AML Alert Triage Agent

An AI-assisted Anti-Money Laundering (AML) alert triage system built for payments and banking compliance workflows. The agent ingests transaction-monitoring alerts, applies a deterministic rules layer, uses an LLM (Groq / Llama-3.3-70b) to score severity and draft disposition rationale, and routes each alert to either a human officer queue or an automated batch-review queue.

**Designed for:** Compliance teams at regulated fintechs who need to triage high volumes of TM alerts without missing genuine suspicious activity.

---

## Architecture

```
Alert → Deterministic Rules → LLM Scoring → Routing → Officer Queue
                                                    → Batch Review Queue
```

| Layer | What it does | Why |
|---|---|---|
| **Rules (`rules.py`)** | Flags sanctions exposure, mandatory AML patterns, risk scoring | Auditable, zero-latency, never probabilistic |
| **LLM Scoring (`scoring.py`)** | Assesses severity (LOW/MEDIUM/HIGH) + confidence | Interprets context the rules layer can't quantify |
| **Routing (`routing.py`)** | Pure function — maps severity × confidence → queue | Deterministic, testable, no LLM involvement |
| **Disposition (`disposition.py`)** | Drafts rationale + investigator checklist | Reduces officer review time from ~30 min → ~5 min |

**Key design constraint:** The agent never autonomously closes or files a SAR. Every consequential decision has a human in the loop.

---

## Evaluation Results

Evaluated on the [IBM AMLSim Example Dataset](https://www.kaggle.com/datasets/anshankul/ibm-amlsim-example-dataset) (391 genuine SAR alerts + 3,128 synthetic false positives):

| Metric | Value |
|---|---|
| **Recall** | **1.0000** (0 missed SAR cases) |
| Precision | 0.1269 |
| Automation rate | 12.5% (alerts auto-cleared without officer review) |
| Recall floor (≥ 0.95) | PASS |

Recall is prioritised over precision — a missed SAR is a regulatory breach; a false positive is just officer time.

---

## Project Structure

```
AML Agent/
├── src/
│   ├── schema.py        # AlertRecord, ScoreResult, TriageResult dataclasses
│   ├── ingestion.py     # Load + enrich AMLSim dataset
│   ├── rules.py         # Deterministic screening layer
│   ├── scoring.py       # LLM severity scoring (Groq)
│   ├── routing.py       # Confidence × risk routing matrix
│   ├── disposition.py   # LLM disposition drafting (Groq)
│   ├── queue.py         # JSONL output writer
│   └── agent.py         # Orchestrator
├── evaluation/
│   ├── harness.py       # Batch evaluation runner
│   └── metrics.py       # Precision/recall metrics + PR curve
├── tests/
│   ├── test_rules.py    # Unit tests — deterministic rules
│   └── test_routing.py  # Unit tests — routing matrix
├── data/
│   └── raw/             # Place AMLSim CSV files here (not tracked)
├── output/              # Generated JSONL queues (not tracked)
├── main.py              # CLI entry point
├── requirements.txt
└── .env.example         # Environment variable template
```

---

## Setup

### 1. Clone and install dependencies

```bash
git clone <repo-url>
cd "AML Agent"
pip install -r requirements.txt
```

### 2. Configure environment variables

```bash
cp .env.example .env
```

Edit `.env` and add your [Groq API key](https://console.groq.com):

```
GROQ_API_KEY=gsk_xxxxxxxxxxxxxxxxxxxx
```

### 3. Download the dataset

Download the IBM AMLSim Example Dataset from [Kaggle](https://www.kaggle.com/datasets/anshankul/ibm-amlsim-example-dataset) and place the CSV files in `data/raw/`:

```
data/raw/
├── alert_transactions.csv
└── tx_log.csv
```

---

## Usage

### Triage a single alert

```bash
python main.py --mode single --alert-id 255
```

Output shows severity, routing decision, LLM rationale, and investigator checklist.

### Process a batch

```bash
python main.py --mode batch --limit 50
```

Results are written to `output/officer_queue.jsonl` and `output/batch_review.jsonl`. Each line is a complete JSON object suitable for import into Google Sheets or a case management system.

### Run evaluation

```bash
python main.py --mode eval
```

Runs the full dataset through the triage pipeline (deterministic proxy — no API calls) and prints precision/recall metrics. Pass `USE_LLM=true` to use real LLM scoring:

```bash
USE_LLM=true python main.py --mode eval
```

Saves `evaluation/results.json` and `evaluation/pr_curve.png`.

### Run tests

```bash
pytest tests/ -v
```

29 unit tests covering the deterministic rules and routing matrix. No API key required.

---

## Routing Logic

```
sanctions_adjacent = True          → OFFICER QUEUE  (override — always wins)
mandatory AML pattern (fan_in,
  cycle, structuring, layering)    → OFFICER QUEUE  (pattern-based override)
confidence < 0.75                  → OFFICER QUEUE  (uncertain → escalate)
severity = HIGH                    → OFFICER QUEUE
severity = MEDIUM + HIGH risk cust → OFFICER QUEUE
severity = MEDIUM + amount breach  → OFFICER QUEUE
otherwise                          → BATCH REVIEW   (likely false positive)
```

Thresholds are configurable via `.env` (`AML_CONFIDENCE_THRESHOLD`, `AML_HIGH_VALUE_THRESHOLD`).

---

## Output Format

Each JSONL line contains a full audit record:

```json
{
  "alert_id": "255",
  "alert_type": "fan_in",
  "queue": "OFFICER_QUEUE",
  "routing_reason": "mandatory_aml_pattern",
  "severity": "HIGH",
  "confidence": 0.91,
  "reasoning": "Fan-in pattern with 12 incoming transactions...",
  "recommended_action": "ESCALATE_TO_SAR",
  "rationale": "Multiple high-frequency inflows from distinct originators...",
  "triggering_factors": ["fan_in pattern (12 transactions)", "IR geography exposure"],
  "investigator_checklist": ["Verify KYC for top 3 originating accounts", "..."],
  "audit_timestamp": "2026-06-10T09:14:32Z"
}
```

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `GROQ_API_KEY` | — | Groq API key (required for LLM modes) |
| `AML_CONFIDENCE_THRESHOLD` | `0.75` | Below this, alerts always go to officer queue |
| `AML_HIGH_VALUE_THRESHOLD` | `15.0` | USD amount that triggers high-value flag |
| `AML_BATCH_LIMIT` | `0` | Max alerts in batch mode (0 = unlimited) |

---

## Dataset Notes

The IBM AMLSim dataset is fully synthetic — generated by a financial transaction simulator. All genuine alerts in the dataset are marked `IS_SAR=True` with `fan_in` or `cycle` patterns. Synthetic false-positive alerts were generated from non-AML-pattern transaction types (`high_value`, `rapid_transfer`, `dormant_account`, `round_amount`) to create a realistic mixed evaluation set.

Geography (country codes, sanctions exposure) is synthetically assigned via account-ID hash since AMLSim does not include real geography data.

---

## Tech Stack

- **Python 3.9+**
- **Groq API** — `llama-3.3-70b-versatile` via OpenAI-compatible SDK
- **pandas** — dataset ingestion and joining
- **matplotlib** — PR curve plotting
- **pytest** — unit tests

"""
AML Alert Triage Agent — CLI entry point.

Usage:
  python main.py --mode single --alert-id ALERT_001
  python main.py --mode batch [--limit 50] [--data-dir .]
  python main.py --mode eval  [--data-dir .]
"""

import argparse
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _print_result(result) -> None:
    from src.routing import OFFICER_QUEUE
    queue_label = "OFFICER QUEUE" if result.queue == OFFICER_QUEUE else "BATCH REVIEW"
    print(f"\n{'='*60}")
    print(f"Alert {result.alert.alert_id}  [{queue_label}]")
    print(f"  Type          : {result.alert.alert_type}")
    print(f"  Amount        : AED {result.alert.total_amount:.2f} ({result.alert.tx_count} tx)")
    print(f"  Countries     : {result.alert.sender_country} → {result.alert.receiver_country}")
    print(f"  Customer risk : {result.alert.customer_risk_band}")
    print(f"  Sanctions     : {result.alert.sanctions_adjacent}")
    print(f"  Severity      : {result.score.severity}  (confidence {result.score.confidence:.2f})")
    print(f"  Routing reason: {result.routing_reason}")
    print(f"  Action        : {result.recommended_action}")
    print(f"  Rationale     : {result.rationale}")
    if result.triggering_factors:
        print("  Triggering factors:")
        for f in result.triggering_factors:
            print(f"    • {f}")
    if result.investigator_checklist:
        print("  Investigator checklist:")
        for item in result.investigator_checklist:
            print(f"    □ {item}")
    print(f"{'='*60}")


def cmd_single(args) -> None:
    from src.ingestion import load_dataset
    from src.agent import triage_alert

    dataset = load_dataset(args.data_dir)
    record = next((r for r in dataset if r.alert_id == args.alert_id), None)
    if record is None:
        print(f"Alert ID '{args.alert_id}' not found in dataset.")
        sys.exit(1)

    print(f"Triaging alert {args.alert_id} ...")
    result = triage_alert(record)
    _print_result(result)
    print(f"\nResult written to output/{result.queue.lower()}.jsonl")


def cmd_batch(args) -> None:
    from src.ingestion import load_dataset
    from src.agent import triage_alert
    from src import queue as q

    dataset = load_dataset(args.data_dir)
    limit = args.limit or int(os.getenv("AML_BATCH_LIMIT", "0")) or len(dataset)
    batch = dataset[:limit]

    q.clear_queues()
    officer_count = 0
    batch_count = 0

    print(f"Processing {len(batch)} alerts ...")
    for i, record in enumerate(batch, 1):
        result = triage_alert(record)
        if result.queue == "OFFICER_QUEUE":
            officer_count += 1
        else:
            batch_count += 1
        if i % 10 == 0 or i == len(batch):
            print(f"  {i}/{len(batch)}  officer={officer_count}  batch={batch_count}", end="\r")

    print(f"\nDone.  Officer queue: {officer_count}  Batch review: {batch_count}")
    print("Output written to output/officer_queue.jsonl and output/batch_review.jsonl")


def cmd_eval(args) -> None:
    from evaluation.harness import run_evaluation
    run_evaluation(args.data_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="AML Alert Triage Agent")
    parser.add_argument("--mode", choices=["single", "batch", "eval"], required=True)
    parser.add_argument("--alert-id", help="Alert ID for single mode")
    parser.add_argument("--limit", type=int, default=0,
                        help="Max alerts for batch mode (0 = all)")
    parser.add_argument("--data-dir", default=".",
                        help="Directory containing AMLSim CSV files")

    args = parser.parse_args()

    if args.mode == "single":
        if not args.alert_id:
            parser.error("--alert-id is required for single mode")
        cmd_single(args)
    elif args.mode == "batch":
        cmd_batch(args)
    elif args.mode == "eval":
        cmd_eval(args)


if __name__ == "__main__":
    main()

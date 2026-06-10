"""Confusion matrix, precision, recall, and precision-recall curve."""

from __future__ import annotations

from pathlib import Path


def compute_metrics(y_true: list[bool], y_pred: list[bool]) -> dict:
    """
    Compute AML-relevant metrics.

    In AML:
    - Positive = is_sar=True (genuine suspicious activity)
    - Predicted positive = routed to OFFICER_QUEUE

    False Negative (missed SAR) = regulatory breach → minimise recall loss.
    False Positive (excess escalation) = wasted analyst time → acceptable cost.
    """
    tp = sum(1 for t, p in zip(y_true, y_pred) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred) if not t and p)
    tn = sum(1 for t, p in zip(y_true, y_pred) if not t and not p)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t and not p)

    total = len(y_true)
    n_sar = sum(y_true)
    n_escalated = sum(y_pred)

    recall = tp / n_sar if n_sar > 0 else 0.0
    precision = tp / n_escalated if n_escalated > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) > 0 else 0.0)
    automation_rate = tn / (tn + fp + 1e-9) if (tn + fp) > 0 else 0.0
    # Fraction of total alerts auto-cleared without officer review
    auto_cleared_rate = (total - n_escalated) / total if total > 0 else 0.0

    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "total": total,
        "n_sar": n_sar,
        "n_escalated": n_escalated,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "automation_rate": round(auto_cleared_rate, 4),
        "recall_meets_floor": recall >= 0.95,
    }


def print_metrics(m: dict) -> None:
    recall_flag = "PASS" if m["recall_meets_floor"] else "FAIL (below 0.95 floor)"
    print("=" * 50)
    print("AML Triage Evaluation Results")
    print("=" * 50)
    print(f"Dataset           : {m['total']} alerts ({m['n_sar']} SAR, {m['total']-m['n_sar']} non-SAR)")
    print(f"Escalated         : {m['n_escalated']} ({m['n_escalated']/m['total']*100:.1f}%)")
    print()
    print("Confusion matrix:")
    print(f"  TP (caught SAR) : {m['tp']}")
    print(f"  FN (missed SAR) : {m['fn']}")
    print(f"  FP (excess esc) : {m['fp']}")
    print(f"  TN (correct clr): {m['tn']}")
    print()
    print(f"Recall            : {m['recall']:.4f}  [{recall_flag}]")
    print(f"Precision         : {m['precision']:.4f}")
    print(f"F1                : {m['f1']:.4f}")
    print(f"Automation rate   : {m['automation_rate']:.4f}  "
          f"({m['automation_rate']*100:.1f}% of alerts auto-cleared)")
    print("=" * 50)


def plot_pr_curve(threshold_results: list[dict]) -> None:
    """Save a precision-recall vs threshold curve to evaluation/pr_curve.png."""
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed — skipping PR curve plot.")
        return

    thresholds = [r["threshold"] for r in threshold_results]
    precisions = [r["precision"] for r in threshold_results]
    recalls = [r["recall"] for r in threshold_results]
    auto_rates = [r["automation_rate"] for r in threshold_results]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))

    # P/R vs threshold
    ax1.plot(thresholds, recalls, "b-o", label="Recall", markersize=4)
    ax1.plot(thresholds, precisions, "r-s", label="Precision", markersize=4)
    ax1.axhline(0.95, color="b", linestyle="--", alpha=0.5, label="Recall floor (0.95)")
    ax1.set_xlabel("Confidence threshold")
    ax1.set_ylabel("Score")
    ax1.set_title("Precision & Recall vs Confidence Threshold")
    ax1.legend()
    ax1.set_ylim(0, 1.05)
    ax1.grid(True, alpha=0.3)

    # Automation rate vs threshold
    ax2.plot(thresholds, [r * 100 for r in auto_rates], "g-^", markersize=4)
    ax2.set_xlabel("Confidence threshold")
    ax2.set_ylabel("Auto-cleared (%)")
    ax2.set_title("Automation Rate vs Confidence Threshold")
    ax2.grid(True, alpha=0.3)

    plt.tight_layout()
    out_path = Path("evaluation/pr_curve.png")
    out_path.parent.mkdir(exist_ok=True)
    plt.savefig(out_path, dpi=150)
    plt.close()
    print(f"PR curve saved to {out_path}")

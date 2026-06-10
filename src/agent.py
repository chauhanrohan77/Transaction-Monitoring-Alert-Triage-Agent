"""Orchestrator — runs one alert through the full triage pipeline."""

from __future__ import annotations

from datetime import datetime, timezone

from src.schema import AlertRecord, TriageResult
from src import rules, scoring, routing, disposition, queue


def triage_alert(record: AlertRecord) -> TriageResult:
    """
    Run a single AlertRecord through the triage pipeline:
      1. Deterministic screening (rules layer)
      2. LLM severity scoring
      3. Confidence × risk routing
      4. LLM disposition drafting
      5. Write to review queue

    Returns a TriageResult with the full audit trail.
    """
    # Step 1 — deterministic flags (already embedded in AlertRecord by ingestion,
    #           but we re-derive here so the rules layer is the single source of truth)
    sanctions = rules.is_sanctions_adjacent(record)
    computed_risk = rules.compute_alert_risk(record)

    # Patch the record's sanctions flag in case it was loaded from a stub
    record.sanctions_adjacent = sanctions

    # Step 2 — LLM severity scoring
    score_result = scoring.score(record)

    # Step 3 — routing
    queue_name, routing_reason = routing.route(record, score_result)

    # Step 4 — LLM disposition draft
    disp = disposition.draft(record, score_result, queue_name, routing_reason)

    result = TriageResult(
        alert=record,
        score=score_result,
        queue=queue_name,
        routing_reason=routing_reason,
        recommended_action=disp["recommended_action"],
        rationale=disp["rationale"],
        triggering_factors=disp["triggering_factors"],
        investigator_checklist=disp.get("investigator_checklist", []),
        audit_timestamp=datetime.now(timezone.utc).isoformat(),
    )

    # Step 5 — persist
    queue.write(result)

    return result

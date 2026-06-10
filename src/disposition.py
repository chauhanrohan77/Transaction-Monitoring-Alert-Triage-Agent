"""
LLM disposition rationale drafting via the xAI Grok API (OpenAI-compatible).

Given an alert, its severity score, and the routing decision, the model
drafts a structured disposition recommendation for the reviewing officer.
The agent recommends; the officer decides.
"""

from __future__ import annotations

import json
import os
import time

from dotenv import load_dotenv
from openai import OpenAI, RateLimitError

from src.schema import AlertRecord, ScoreResult

load_dotenv()

MODEL = "llama-3.3-70b-versatile"
_CLIENT: OpenAI | None = None

_SYSTEM_PROMPT = """You are a senior AML compliance analyst at a UAE-regulated fintech.
You are drafting a disposition recommendation for a compliance officer to review.

IMPORTANT: You are NOT making the final decision. You are preparing a concise,
well-reasoned draft that the officer will use to reach their own judgement.

Recommended action guidance:
- CLOSE_FALSE_POSITIVE: alert attributes are consistent with normal activity;
  no material risk indicators beyond the triggering rule.
- KEEP_MONITORING: some risk indicators present but not sufficient for SAR at
  this time; recommend continued transaction monitoring.
- ESCALATE_TO_SAR: multiple converging risk indicators suggest the transaction
  may constitute suspicious activity warranting a Suspicious Activity Report.

Your rationale must cite specific alert attributes, never generic statements.
The investigator_checklist should give the officer actionable next steps."""

_TOOL = {
    "type": "function",
    "function": {
        "name": "draft_disposition",
        "description": "Draft a structured disposition recommendation for a compliance officer.",
        "parameters": {
            "type": "object",
            "properties": {
                "recommended_action": {
                    "type": "string",
                    "enum": ["CLOSE_FALSE_POSITIVE", "KEEP_MONITORING", "ESCALATE_TO_SAR"],
                    "description": "Recommended action for this alert.",
                },
                "rationale": {
                    "type": "string",
                    "description": "2-4 sentence narrative citing specific triggering factors.",
                },
                "triggering_factors": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "3-6 specific data points or rule matches that drove this recommendation.",
                },
                "investigator_checklist": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "3-5 follow-up questions or checks for the reviewing officer.",
                },
            },
            "required": [
                "recommended_action",
                "rationale",
                "triggering_factors",
                "investigator_checklist",
            ],
        },
    },
}


def _client() -> OpenAI:
    global _CLIENT
    if _CLIENT is None:
        api_key = os.getenv("GROQ_API_KEY")
        if not api_key:
            raise EnvironmentError(
                "GROQ_API_KEY is not set. Copy .env.example to .env and add your key."
            )
        _CLIENT = OpenAI(api_key=api_key, base_url="https://api.groq.com/openai/v1")
    return _CLIENT


def draft(record: AlertRecord, score: ScoreResult, queue: str,
          routing_reason: str) -> dict:
    """
    Draft a disposition recommendation and return a dict with keys:
    recommended_action, rationale, triggering_factors, investigator_checklist.
    """
    user_message = (
        f"## Alert details\n\n{record.as_context_block()}\n\n"
        f"## Severity assessment\n"
        f"- Severity: {score.severity}\n"
        f"- Confidence: {score.confidence:.2f}\n"
        f"- Analyst reasoning: {score.reasoning}\n\n"
        f"## Routing decision\n"
        f"- Queue: {queue}\n"
        f"- Routing reason: {routing_reason}\n\n"
        "Please draft the disposition recommendation."
    )

    for attempt in range(3):
        try:
            response = _client().chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user", "content": user_message},
                ],
                tools=[_TOOL],
                tool_choice={"type": "function", "function": {"name": "draft_disposition"}},
            )
            break
        except RateLimitError:
            if attempt == 2:
                raise
            wait = 20 * (attempt + 1)
            print(f"  Rate limited — retrying in {wait}s...")
            time.sleep(wait)

    args = json.loads(response.choices[0].message.tool_calls[0].function.arguments)

    action = str(args.get("recommended_action", "KEEP_MONITORING")).upper()
    if action not in ("CLOSE_FALSE_POSITIVE", "KEEP_MONITORING", "ESCALATE_TO_SAR"):
        action = "KEEP_MONITORING"

    return {
        "recommended_action": action,
        "rationale": str(args.get("rationale", "")),
        "triggering_factors": list(args.get("triggering_factors", [])),
        "investigator_checklist": list(args.get("investigator_checklist", [])),
    }

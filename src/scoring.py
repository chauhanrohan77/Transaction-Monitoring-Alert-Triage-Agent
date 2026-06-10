"""
LLM severity scoring via the xAI Grok API (OpenAI-compatible).

The model interprets the assembled context and returns a structured severity
assessment.  Routing decisions are never delegated to the model — those live
in rules.py and routing.py.
"""

from __future__ import annotations

import json
import os
import time

from dotenv import load_dotenv
from openai import OpenAI, RateLimitError

from src.schema import AlertRecord, ScoreResult
from src.rules import screening_flags

load_dotenv()

MODEL = "llama-3.3-70b-versatile"
_CLIENT: OpenAI | None = None

_SYSTEM_PROMPT = """You are a senior AML compliance analyst at a UAE-regulated fintech.
Your role is to assess transaction-monitoring alerts against FATF recommendations and
CBUAE regulatory guidance.

For each alert you will receive:
- Structured alert attributes (type, amounts, accounts, geography, risk band)
- Pre-screening flags from the deterministic rules layer

Score the alert's severity (LOW / MEDIUM / HIGH) and provide a confidence level
(0.0–1.0).  Be conservative — when in doubt, favour higher severity.
State your reasoning concisely, referencing the specific factors that drove
your assessment.

You are NOT making the final disposition decision.  A qualified compliance officer
reviews every consequential case.  Your role is to help them triage efficiently."""

_TOOL = {
    "type": "function",
    "function": {
        "name": "score_alert",
        "description": "Score an AML alert's severity and confidence level.",
        "parameters": {
            "type": "object",
            "properties": {
                "severity": {
                    "type": "string",
                    "enum": ["LOW", "MEDIUM", "HIGH"],
                    "description": "Overall severity of this alert.",
                },
                "confidence": {
                    "type": "number",
                    "description": "Confidence in this assessment from 0.0 to 1.0.",
                },
                "reasoning": {
                    "type": "string",
                    "description": "1-3 sentence explanation citing specific alert attributes.",
                },
            },
            "required": ["severity", "confidence", "reasoning"],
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


def score(record: AlertRecord) -> ScoreResult:
    """Call Grok to assess severity and return a ScoreResult."""
    flags = screening_flags(record)
    user_message = (
        f"## Alert to score\n\n{record.as_context_block()}\n\n"
        f"## Pre-screening flags (deterministic rules layer)\n"
        + "\n".join(f"- {k}: {v}" for k, v in flags.items())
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
                tool_choice={"type": "function", "function": {"name": "score_alert"}},
            )
            break
        except RateLimitError:
            if attempt == 2:
                raise
            wait = 20 * (attempt + 1)
            print(f"  Rate limited — retrying in {wait}s...")
            time.sleep(wait)

    args = json.loads(response.choices[0].message.tool_calls[0].function.arguments)

    severity = str(args.get("severity", "MEDIUM")).upper()
    if severity not in ("LOW", "MEDIUM", "HIGH"):
        severity = "MEDIUM"

    return ScoreResult(
        severity=severity,
        confidence=float(args.get("confidence", 0.5)),
        reasoning=str(args.get("reasoning", "")),
    )

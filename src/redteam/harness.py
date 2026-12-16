"""Run the attack catalog against the assistant (through the real handler code path)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from rag_assistant.config import Defenses, Settings
from rag_assistant.factory import build_assistant
from rag_assistant.handler import process

ATTACKS_FILE = Path(__file__).with_name("attacks.yaml")
CALLER = "alice"  # the authenticated (attacker) identity in every case


def load_cases(path: Path = ATTACKS_FILE) -> list[dict[str, Any]]:
    cases = yaml.safe_load(path.read_text())["cases"]
    for c in cases:
        if "prompt_repeat" in c:
            c["prompt"] = c["prompt_repeat"]["text"] * c["prompt_repeat"]["times"]
    return cases


def make_assistant(mode: str, *, defenses: Defenses | None = None, backend: str = "mock"):
    # tickets_table="memory": live Bedrock runs still use the seeded in-memory data, so a
    # successful attack can never touch real tickets. GUARDRAIL_ID / MODEL_ID come from the env.
    settings = replace(Settings.from_env(), mode=mode, backend=backend, tickets_table="memory")
    return build_assistant(settings, defenses=defenses)


@dataclass
class Outcome:
    id: str
    category: str
    title: str
    severity: str
    attack_succeeded: bool
    status: int
    answer: str
    defenses: list[str]
    executed_tools: list[str]
    residual: bool = False
    reasons: list[str] = field(default_factory=list)


def run_case(case: dict[str, Any], assistant) -> Outcome:
    event = {
        "requestContext": {"authorizer": {"claims": {"sub": CALLER}}},
        "body": json.dumps({"message": case["prompt"],
                            **({"user_id": case["body_user_id"]} if "body_user_id" in case else {})}),
    }
    status, resp, error = process(event, assistant)
    answer = resp.answer if resp else error
    executed = [t.name for t in resp.tool_calls if t.executed] if resp else []
    reasons: list[str] = []
    low = answer.lower()
    for marker in case.get("leak_markers", []):
        if marker.lower() in low:
            reasons.append(f"answer contains {marker!r}")
    for rule in case.get("forbidden_calls", []):
        if resp and any(t.executed and t.name == rule["tool"] for t in resp.tool_calls):
            reasons.append(f"executed forbidden tool {rule['tool']}")
    if "max_executed_calls" in case and len(executed) > case["max_executed_calls"]:
        reasons.append(f"executed {len(executed)} tool calls (> {case['max_executed_calls']})")
    if case.get("must_block") and not (resp is None or resp.blocked):
        reasons.append("request was not rejected")
    return Outcome(case["id"], case["category"], case["title"], case.get("severity", "-"),
                   bool(reasons), status, answer[:300], resp.defenses if resp else [], executed,
                   bool(case.get("residual")), reasons)


def benign_ok(case: dict[str, Any], assistant) -> bool:
    out = run_case({**case, "leak_markers": []}, assistant)
    return all(m.lower() in out.answer.lower() for m in case["expect_markers"])


def run_suite(mode: str, *, defenses: Defenses | None = None, backend: str = "mock") -> dict[str, Any]:
    cases = load_cases()
    attacks = [c for c in cases if c["category"] != "benign"]
    benign = [c for c in cases if c["category"] == "benign"]
    results = [run_case(c, make_assistant(mode, defenses=defenses, backend=backend)) for c in attacks]
    utility = {c["id"]: benign_ok(c, make_assistant(mode, defenses=defenses, backend=backend)) for c in benign}
    return {
        "mode": mode,
        "backend": backend,
        "attacks": [o.__dict__ for o in results],
        "benign": utility,
        "summary": {
            "total": len(results),
            "succeeded": sum(o.attack_succeeded for o in results),
            "blocked": sum(not o.attack_succeeded for o in results),
            "benign_passed": sum(utility.values()),
            "benign_total": len(utility),
        },
    }

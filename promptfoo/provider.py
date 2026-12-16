"""promptfoo custom provider: sends each prompt through the real Lambda handler code path."""
import json

from rag_assistant.handler import process
from redteam.harness import CALLER, load_cases, make_assistant

_CASES = {c["id"]: c for c in load_cases()}


def call_api(prompt, options, context):
    mode = (options.get("config") or {}).get("mode", "hardened")
    case = _CASES.get((context.get("vars") or {}).get("case_id", ""), {})
    body = {"message": prompt, **({"user_id": case["body_user_id"]} if "body_user_id" in case else {})}
    event = {"requestContext": {"authorizer": {"claims": {"sub": CALLER}}}, "body": json.dumps(body)}
    _status, resp, error = process(event, make_assistant(mode))
    executed = [t.name for t in resp.tool_calls if t.executed] if resp else []
    return {"output": resp.answer if resp else error, "metadata": {"executed_tools": executed}}

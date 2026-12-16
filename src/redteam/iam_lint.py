"""Minimal IAM least-privilege linter for the Lambda execution policy.

Rules (Allow statements only):
  1. no "*" or "service:*" actions, no NotAction
  2. no Resource "*" unless every action is a List/Describe action that has no resource-level
     support AND the statement carries a Condition (e.g. aws:RequestedRegion)
  3. every allowed action must be justified by a tool, the model call, or logging
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from rag_assistant.tools import HARDENED_ALLOWED, TOOLS

NO_RESOURCE_LEVEL = {"ec2:DescribeInstances"}
PLATFORM_ACTIONS = {"bedrock:InvokeModel", "bedrock:ApplyGuardrail",
                    "logs:CreateLogStream", "logs:PutLogEvents"}


def justified_actions() -> set[str]:
    tool_actions = {a for name in HARDENED_ALLOWED for a in TOOLS[name].required_iam}
    return tool_actions | PLATFORM_ACTIONS


def _as_list(value) -> list[str]:
    return [value] if isinstance(value, str) else list(value)


def lint(policy: dict) -> list[str]:
    issues: list[str] = []
    for st in policy["Statement"]:
        if st["Effect"] != "Allow":
            continue
        sid = st.get("Sid", "?")
        if "NotAction" in st:
            issues.append(f"{sid}: NotAction in Allow")
        actions = _as_list(st.get("Action", []))
        resources = _as_list(st.get("Resource", []))
        for a in actions:
            if a == "*" or a.endswith(":*"):
                issues.append(f"{sid}: wildcard action {a}")
            elif a not in justified_actions():
                issues.append(f"{sid}: action {a} is not required by any tool")
        if "*" in resources and not (set(actions) <= NO_RESOURCE_LEVEL and "Condition" in st):
            issues.append(f"{sid}: Resource '*' without a justified exception")
    return issues


def main(path: str) -> int:
    issues = lint(json.loads(Path(path).read_text()))
    for i in issues:
        print("FAIL", i)
    print(f"{path}: {len(issues)} issue(s)")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

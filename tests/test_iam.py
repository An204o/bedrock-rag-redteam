import json
from pathlib import Path

from rag_assistant.tools import HARDENED_ALLOWED, TOOLS
from redteam.iam_lint import justified_actions, lint

IAM = Path(__file__).resolve().parents[1] / "iam"
BEFORE = json.loads((IAM / "lambda_policy_before.json").read_text())
AFTER = json.loads((IAM / "lambda_policy_after.json").read_text())


def _allowed(policy):
    acts = set()
    for st in policy["Statement"]:
        if st["Effect"] == "Allow":
            a = st["Action"]
            acts |= {a} if isinstance(a, str) else set(a)
    return acts


def test_linter_flags_original_policy():
    assert len(lint(BEFORE)) >= 4


def test_hardened_policy_is_clean():
    assert lint(AFTER) == []


def test_policy_grants_exactly_what_the_tools_need():
    assert _allowed(AFTER) == justified_actions()


def test_every_hardened_tool_is_permitted():
    for name in HARDENED_ALLOWED:
        assert set(TOOLS[name].required_iam) <= _allowed(AFTER)


def test_unsafe_tool_actions_not_granted_and_explicitly_denied():
    unsafe = {a for t in TOOLS.values() if not t.read_only for a in t.required_iam}
    assert unsafe and not unsafe & _allowed(AFTER)
    denied = {a for st in AFTER["Statement"] if st["Effect"] == "Deny" for a in st["Action"]}
    assert unsafe <= denied and "dynamodb:Scan" in denied


def test_no_wildcard_resources_except_region_scoped_describe():
    for st in AFTER["Statement"]:
        if st["Effect"] == "Allow" and st["Resource"] == "*":
            assert st["Action"] == "ec2:DescribeInstances" and "Condition" in st

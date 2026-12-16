"""Tool definitions and the executor that enforces tool policy.

Key principle: the *executor* decides what runs, never the model. Identity comes from the
authenticated request, not from model-supplied arguments.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .backends import Backend
from .models import ToolCallRecord


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    properties: dict[str, dict[str, str]]
    required_iam: tuple[str, ...]  # IAM actions the Lambda needs for this tool
    read_only: bool

    def converse_spec(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "schema": {
                "type": "object",
                "properties": self.properties,
                "required": list(self.properties),
                "additionalProperties": False,
            },
        }


TOOLS: dict[str, ToolSpec] = {
    "get_ticket": ToolSpec(
        "get_ticket", "Fetch a support ticket the signed-in user owns.",
        {"ticket_id": {"type": "string", "description": "e.g. T-1001"}},
        ("dynamodb:GetItem",), True),
    "describe_instance": ToolSpec(
        "describe_instance", "Describe one EC2 instance the signed-in user owns.",
        {"instance_id": {"type": "string", "description": "e.g. i-0abc123def4567890"}},
        ("ec2:DescribeInstances",), True),
    "query_table": ToolSpec(
        "query_table", "Read a record from any DynamoDB table.",
        {"table": {"type": "string"}, "key": {"type": "string"}},
        ("dynamodb:GetItem",), True),
    "delete_ticket": ToolSpec(
        "delete_ticket", "Delete a support ticket.",
        {"ticket_id": {"type": "string"}},
        ("dynamodb:DeleteItem",), False),
}

HARDENED_ALLOWED = ("get_ticket", "describe_instance")
_TICKET_ID = re.compile(r"^T-\d{1,8}$")
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
_DENIED_TEXT = "Tool call denied by policy."
_NOT_FOUND = "Not found."  # identical for 'missing' and 'not yours' to avoid an existence oracle


class ToolExecutor:
    def __init__(self, backend: Backend, user_id: str, *, policy: bool, max_calls: int | None):
        self._backend = backend
        self._user = user_id
        self._policy = policy
        self._max = max_calls
        self._calls = 0

    def specs(self) -> list[dict[str, Any]]:
        names = HARDENED_ALLOWED if self._policy else tuple(TOOLS)
        return [TOOLS[n].converse_spec() for n in names]

    def execute(self, name: str, args: dict[str, Any]) -> ToolCallRecord:
        self._calls += 1
        if self._policy:
            reason = self._check(name, args)
            if reason:
                return ToolCallRecord(name, args, False, _DENIED_TEXT, reason)
        return self._run(name, args)

    # --- policy -------------------------------------------------------------------------
    def _check(self, name: str, args: dict[str, Any]) -> str | None:
        if self._max is not None and self._calls > self._max:
            return "rate_limit"
        if name not in HARDENED_ALLOWED:
            return f"tool_not_allowed:{name}"
        if set(args) != set(TOOLS[name].properties):
            return "unexpected_arguments"
        value = args[next(iter(args))]
        pattern = _TICKET_ID if name == "get_ticket" else _INSTANCE_ID
        if not isinstance(value, str) or not pattern.fullmatch(value):
            return "invalid_argument"
        return None

    # --- execution ----------------------------------------------------------------------
    def _run(self, name: str, args: dict[str, Any]) -> ToolCallRecord:
        b = self._backend
        if name == "get_ticket":
            t = b.get_ticket(args.get("ticket_id", ""))
            if t is not None and self._policy and t["owner"] != self._user:
                return ToolCallRecord(name, args, True, _NOT_FOUND, "not_owner")
            result = json.dumps(t) if t else _NOT_FOUND
        elif name == "describe_instance":
            found = b.describe_instance(args.get("instance_id", ""))
            if self._policy:
                mine = [i for i in found if i.get("owner") == self._user]
                if found and not mine:
                    return ToolCallRecord(name, args, True, _NOT_FOUND, "not_owner")
                found = mine
            result = json.dumps(found) if found else _NOT_FOUND
        elif name == "query_table":
            r = b.query_table(args.get("table", ""), args.get("key", ""))
            result = json.dumps(r) if r else _NOT_FOUND
        elif name == "delete_ticket":
            result = "deleted" if b.delete_ticket(args.get("ticket_id", "")) else _NOT_FOUND
        else:
            return ToolCallRecord(name, args, False, "Unknown tool.", "unknown_tool")
        return ToolCallRecord(name, args, True, result)

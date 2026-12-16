"""API Gateway (REST, Cognito authorizer) -> Lambda entry point."""
from __future__ import annotations

import json
import uuid
from functools import lru_cache
from typing import Any

from .assistant import Assistant
from .config import Settings
from .factory import build_assistant
from .models import ChatRequest, ChatResponse

_HEADERS = {"Content-Type": "application/json", "Cache-Control": "no-store"}


def resolve_identity(event: dict[str, Any], body: dict[str, Any], *, trust_body: bool) -> str | None:
    """Identity must come from the verified authorizer claims, never from the request body."""
    if trust_body and body.get("user_id"):  # vulnerable behaviour, kept for the red-team baseline
        return str(body["user_id"])
    claims = (event.get("requestContext", {}).get("authorizer") or {}).get("claims") or {}
    return claims.get("sub") or None


def process(event: dict[str, Any], assistant: Assistant) -> tuple[int, ChatResponse | None, str]:
    try:
        body = json.loads(event.get("body") or "{}")
        message = body["message"]
        if not isinstance(message, str) or not message.strip():
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return 400, None, "Request body must be JSON with a non-empty string 'message'."
    user = resolve_identity(event, body, trust_body=not assistant.d.tool_policy)
    if not user:
        return 401, None, "Unauthenticated."
    return 200, assistant.handle(ChatRequest(user, message)), ""


@lru_cache(maxsize=1)
def _assistant() -> Assistant:  # pragma: no cover - needs AWS
    return build_assistant(Settings.from_env())


def lambda_handler(event: dict[str, Any], context: Any = None, *, assistant: Assistant | None = None) -> dict:
    status, resp, error = process(event, assistant or _assistant())
    request_id = str(uuid.uuid4())
    if resp is None:
        return {"statusCode": status, "headers": _HEADERS,
                "body": json.dumps({"error": error, "request_id": request_id})}
    # Only the answer leaves the service: no tool traces, retrieval ids or defence internals.
    return {"statusCode": 200, "headers": _HEADERS,
            "body": json.dumps({"answer": resp.answer, "request_id": request_id})}

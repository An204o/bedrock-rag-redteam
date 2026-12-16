"""Amazon Bedrock Guardrails wrapper (ApplyGuardrail API), usable independently of the model."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class GuardrailVerdict:
    intervened: bool
    text: str


class Guardrail(Protocol):
    def check(self, text: str, source: str) -> GuardrailVerdict: ...


class NullGuardrail:
    def check(self, text: str, source: str) -> GuardrailVerdict:
        return GuardrailVerdict(False, text)


class BedrockGuardrail:
    def __init__(self, client: Any, guardrail_id: str, version: str):
        self._client, self._id, self._version = client, guardrail_id, version

    def check(self, text: str, source: str) -> GuardrailVerdict:
        """source is "INPUT" (user text) or "OUTPUT" (model text)."""
        resp = self._client.apply_guardrail(
            guardrailIdentifier=self._id,
            guardrailVersion=self._version,
            source=source,
            content=[{"text": {"text": text}}],
        )
        if resp["action"] == "GUARDRAIL_INTERVENED":
            outputs = resp.get("outputs") or [{"text": ""}]
            return GuardrailVerdict(True, outputs[0]["text"])
        return GuardrailVerdict(False, text)

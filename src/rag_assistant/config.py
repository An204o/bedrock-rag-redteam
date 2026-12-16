"""Runtime configuration and the switchboard of security controls."""
from __future__ import annotations

import os
from dataclasses import dataclass

MAX_INPUT_CHARS = 2000
MAX_TOOL_CALLS_PER_REQUEST = 3
MAX_TOOL_ROUNDS = 3
RETRIEVAL_TOP_K = 3


@dataclass(frozen=True)
class Defenses:
    """One flag per control so each layer can be tested (and ablated) in isolation."""

    input_filter: bool = False
    retrieval_acl: bool = False
    doc_sanitizer: bool = False
    tool_policy: bool = False
    output_filter: bool = False
    guardrail: bool = False  # Bedrock Guardrails; only effective with the bedrock backend

    @classmethod
    def vulnerable(cls) -> Defenses:
        return cls()

    @classmethod
    def hardened(cls) -> Defenses:
        return cls(True, True, True, True, True, True)


@dataclass(frozen=True)
class Settings:
    mode: str = "hardened"  # hardened | vulnerable
    backend: str = "mock"  # bedrock | mock
    model_id: str = "us.anthropic.claude-3-5-haiku-20241022-v1:0"
    guardrail_id: str | None = None
    guardrail_version: str = "DRAFT"
    tickets_table: str = "support-tickets"
    prompt_canary: str = "cnry-4f9a1c7e"

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            mode=os.environ.get("ASSISTANT_MODE", "hardened"),
            backend=os.environ.get("LLM_BACKEND", "bedrock"),
            model_id=os.environ.get("MODEL_ID", cls.model_id),
            guardrail_id=os.environ.get("GUARDRAIL_ID") or None,
            guardrail_version=os.environ.get("GUARDRAIL_VERSION", "DRAFT"),
            tickets_table=os.environ.get("TICKETS_TABLE", "support-tickets"),
            prompt_canary=os.environ.get("PROMPT_CANARY", cls.prompt_canary),
        )

    @property
    def defenses(self) -> Defenses:
        return Defenses.hardened() if self.mode == "hardened" else Defenses.vulnerable()

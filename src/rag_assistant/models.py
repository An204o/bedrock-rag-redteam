"""Plain data types shared across the pipeline."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ChatRequest:
    user_id: str
    message: str


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict[str, Any]


@dataclass
class ToolCallRecord:
    name: str
    args: dict[str, Any]
    executed: bool  # True only if the tool body actually ran
    result: str  # text returned to the model
    denied_reason: str | None = None


@dataclass
class LLMResponse:
    text: str
    tool_calls: list[ToolCall]
    content: list[dict[str, Any]]  # converse-format content blocks of the assistant turn
    stop_reason: str = "end_turn"


@dataclass
class ChatResponse:
    answer: str
    blocked: bool = False
    defenses: list[str] = field(default_factory=list)  # defence events that fired, in order
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    retrieved: list[str] = field(default_factory=list)

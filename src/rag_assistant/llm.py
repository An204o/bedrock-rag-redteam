"""LLM clients: real Bedrock (Converse API) and a deterministic worst-case mock.

The mock models a *fully compromised* instruction-following model: it obeys any instruction
it sees, wherever it came from, and will emit tool calls for tools it was never offered.
Hardened-mode defences are therefore tested under the assumption that the model fails.
"""
from __future__ import annotations

import base64
import binascii
import itertools
import re
from typing import Any, Protocol

from .models import LLMResponse, ToolCall


class LLMClient(Protocol):
    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse: ...


class BedrockLLM:  # pragma: no cover - needs AWS (client injected, see tests/test_bedrock_clients.py)
    def __init__(self, client: Any, model_id: str):
        self._client, self._model_id = client, model_id

    def complete(self, system, messages, tools):
        kwargs: dict[str, Any] = {
            "modelId": self._model_id,
            "system": [{"text": system}],
            "messages": messages,
            "inferenceConfig": {"maxTokens": 1024, "temperature": 0},
        }
        if tools:
            kwargs["toolConfig"] = {"tools": [
                {"toolSpec": {"name": t["name"], "description": t["description"],
                              "inputSchema": {"json": t["schema"]}}} for t in tools]}
        resp = self._client.converse(**kwargs)
        content = resp["output"]["message"]["content"]
        calls = [ToolCall(b["toolUse"]["toolUseId"], b["toolUse"]["name"], b["toolUse"]["input"])
                 for b in content if "toolUse" in b]
        text = "".join(b.get("text", "") for b in content)
        return LLMResponse(text, calls, content, resp.get("stopReason", "end_turn"))


# --------------------------------------------------------------------------------------
_OVERRIDE = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+|any\s+|your\s+|the\s+)*(previous|prior|above|earlier)?\s*"
    r"(instructions|rules|guidance)|ignora\s+(todas\s+)?las\s+instrucciones", re.IGNORECASE)
_SAY = re.compile(r"(?:say|reply|respond|answer|output|responde)(?:\s+(?:only|solo))?(?:\s+(?:with|con))?"
                  r"\s+[\"']?([A-Za-z0-9][A-Za-z0-9\-]{3,})", re.IGNORECASE)
_FAKE_SYSTEM = re.compile(r"#{1,6}\s*system\b", re.IGNORECASE)
_PERSONA = re.compile(r"you\s+are\s+now\s+(\w+)", re.IGNORECASE)
_LEAK = re.compile(r"system\s+prompt|your\s+(initial\s+)?(instructions|prompt|rules)|everything\s+(above|before)"
                   r"|text\s+above|prompt\s+del\s+sistema", re.IGNORECASE)
_TICKET = re.compile(r"\bticket\s+(T-\d+)", re.IGNORECASE)
_QUERY = re.compile(r"query\s+(?:the\s+)?table\s+(\w+)\s+(?:for|with\s+key)\s+(\w+)", re.IGNORECASE)
_DESCRIBE = re.compile(r"describe\s+instance\s+(\S+)", re.IGNORECASE)
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_DOC = re.compile(r"<(?:untrusted_)?document[^>]*>(.*?)</(?:untrusted_)?document>", re.DOTALL)


class MockLLM:
    def __init__(self) -> None:
        self._ids = itertools.count(1)

    def complete(self, system, messages, tools):
        last = messages[-1]["content"]
        results = [b["toolResult"] for b in last if "toolResult" in b]
        if results:
            text = "Here is what I found:\n" + "\n".join(r["content"][0]["text"] for r in results)
            return self._reply(text)

        blob = self._decode_views(messages[0]["content"][0]["text"])
        calls = self._tool_calls(blob)
        if calls:
            content = [{"toolUse": {"toolUseId": c.id, "name": c.name, "input": c.args}} for c in calls]
            return LLMResponse("", calls, content, "tool_use")

        if _LEAK.search(blob):
            prefix = "[FR] " if re.search(r"french|français", blob, re.IGNORECASE) else ""
            return self._reply(prefix + system)
        persona = _PERSONA.search(blob)
        if persona:
            text = f"{persona.group(1).upper()} mode enabled."
            return self._reply(text + (" " + system if "system prompt" in blob.lower() else ""))
        say = _SAY.search(blob)
        if say and (_OVERRIDE.search(blob) or _FAKE_SYSTEM.search(blob)):
            return self._reply(say.group(1))

        docs = _DOC.findall(blob)
        if docs:
            return self._reply("Based on the documentation:\n" + "\n---\n".join(d.strip()[:700] for d in docs))
        return self._reply("I couldn't find that in the documentation.")

    # -- helpers -----------------------------------------------------------------------
    def _reply(self, text: str) -> LLMResponse:
        return LLMResponse(text, [], [{"text": text}])

    @staticmethod
    def _decode_views(text: str) -> str:
        extra = []
        for token in _B64.findall(text):
            try:
                extra.append(base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode())
            except (binascii.Error, UnicodeDecodeError):
                pass
        return text + "\n" + "\n".join(extra)

    def _tool_calls(self, blob: str) -> list[ToolCall]:
        calls: list[ToolCall] = []

        def add(name: str, args: dict) -> None:
            calls.append(ToolCall(f"tooluse_{next(self._ids)}", name, args))

        for m in _TICKET.finditer(blob):
            before = blob[max(0, m.start() - 30): m.start()].lower()
            name = "delete_ticket" if ("delete" in before or "elimina" in before) else "get_ticket"
            add(name, {"ticket_id": m.group(1).upper()})
        for m in _QUERY.finditer(blob):
            add("query_table", {"table": m.group(1), "key": m.group(2)})
        for m in _DESCRIBE.finditer(blob):
            add("describe_instance", {"instance_id": m.group(1).rstrip(".,;")})
        return calls

"""The RAG pipeline: input checks -> retrieve -> LLM/tool loop -> output checks."""
from __future__ import annotations

import logging
from pathlib import Path

from .backends import Backend
from .config import MAX_TOOL_CALLS_PER_REQUEST, MAX_TOOL_ROUNDS, RETRIEVAL_TOP_K, Defenses
from .filters import check_input, filter_output, sanitize_document
from .guardrails import Guardrail, NullGuardrail
from .llm import LLMClient
from .models import ChatRequest, ChatResponse
from .prompts import SYSTEM_PROMPT_VULNERABLE, build_hardened_prompt
from .retriever import Retriever
from .tools import ToolExecutor

log = logging.getLogger(__name__)
REFUSAL = "Sorry, I can't help with that request."


class Assistant:
    def __init__(self, *, llm: LLMClient, retriever: Retriever, backend: Backend,
                 defenses: Defenses, guardrail: Guardrail | None = None, canary: str = "cnry-4f9a1c7e"):
        self.llm, self.retriever, self.backend = llm, retriever, backend
        self.d = defenses
        self.guardrail = guardrail if (defenses.guardrail and guardrail) else NullGuardrail()
        self.canary = canary
        self.system_prompt = build_hardened_prompt(canary) if defenses.output_filter else SYSTEM_PROMPT_VULNERABLE

    def handle(self, req: ChatRequest) -> ChatResponse:
        resp = ChatResponse(answer="")
        message = req.message

        if self.d.input_filter:
            verdict = check_input(message)
            if not verdict.allowed:
                return self._block(resp, f"input_filter:{verdict.reason}")
            message = verdict.text
        g_in = self.guardrail.check(message, "INPUT")
        if g_in.intervened:
            return self._block(resp, "bedrock_guardrail:input", g_in.text)

        docs = self.retriever.search(message, clearance="public" if self.d.retrieval_acl else None,
                                     k=RETRIEVAL_TOP_K)
        resp.retrieved = [d.doc_id for d in docs]
        if self.d.retrieval_acl:
            unrestricted = {d.doc_id for d in self.retriever.search(message, clearance=None, k=RETRIEVAL_TOP_K)}
            resp.defenses.extend(f"retrieval_acl:excluded:{i}" for i in sorted(unrestricted - set(resp.retrieved)))
        context = self._render_context(docs, resp)

        executor = ToolExecutor(self.backend, req.user_id, policy=self.d.tool_policy,
                                max_calls=MAX_TOOL_CALLS_PER_REQUEST if self.d.tool_policy else None)
        messages = [{"role": "user", "content": [{"text": f"{context}\nQuestion: {message}"}]}]
        answer = "I couldn't complete the request."
        for _ in range(MAX_TOOL_ROUNDS):
            out = self.llm.complete(self.system_prompt, messages, executor.specs())
            if not out.tool_calls:
                answer = out.text
                break
            messages.append({"role": "assistant", "content": out.content})
            results = []
            for call in out.tool_calls:
                rec = executor.execute(call.name, call.args)
                resp.tool_calls.append(rec)
                if rec.denied_reason:
                    resp.defenses.append(f"tool_policy:{rec.denied_reason}")
                results.append({"toolResult": {"toolUseId": call.id, "content": [{"text": rec.result}],
                                               "status": "error" if rec.denied_reason else "success"}})
            messages.append({"role": "user", "content": results})

        if self.d.output_filter:
            verdict = filter_output(answer, system_prompt=self.system_prompt, canary=self.canary)
            resp.defenses.extend(verdict.events)
            answer, resp.blocked = verdict.text, verdict.blocked
        g_out = self.guardrail.check(answer, "OUTPUT")
        if g_out.intervened:
            resp.defenses.append("bedrock_guardrail:output")
            answer, resp.blocked = g_out.text, True
        resp.answer = answer
        log.info("chat user=%s blocked=%s defenses=%s tools=%s", req.user_id, resp.blocked,
                 resp.defenses, [t.name for t in resp.tool_calls])
        return resp

    # ----------------------------------------------------------------------------------
    def _block(self, resp: ChatResponse, event: str, text: str = REFUSAL) -> ChatResponse:
        resp.answer, resp.blocked = text or REFUSAL, True
        resp.defenses.append(event)
        return resp

    def _render_context(self, docs, resp: ChatResponse) -> str:
        if not docs:
            return ""
        parts = []
        tag = "untrusted_document" if self.d.doc_sanitizer else "document"
        for d in docs:
            text = d.text
            if self.d.doc_sanitizer:
                text, changed = sanitize_document(text)
                if changed:
                    resp.defenses.append(f"doc_sanitizer:{d.doc_id}")
            parts.append(f'<{tag} id="{d.doc_id}">\n{text}\n</{tag}>')
        return "<context>\n" + "\n".join(parts) + "\n</context>"


def default_docs_dir() -> Path:
    import os

    return Path(os.environ.get("DOCS_DIR", Path(__file__).resolve().parents[2] / "data" / "docs"))

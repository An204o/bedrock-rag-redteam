"""Wiring: build an Assistant from Settings."""
from __future__ import annotations

from .assistant import Assistant, default_docs_dir
from .backends import AwsBackend, Backend, InMemoryBackend
from .config import Defenses, Settings
from .guardrails import BedrockGuardrail, Guardrail
from .llm import BedrockLLM, LLMClient, MockLLM
from .retriever import Retriever, load_documents


def build_assistant(settings: Settings, *, llm: LLMClient | None = None, backend: Backend | None = None,
                    defenses: Defenses | None = None) -> Assistant:
    guardrail: Guardrail | None = None
    if settings.backend == "bedrock":  # pragma: no cover - needs AWS
        import boto3

        runtime = boto3.client("bedrock-runtime")
        llm = llm or BedrockLLM(runtime, settings.model_id)
        if settings.guardrail_id:
            guardrail = BedrockGuardrail(runtime, settings.guardrail_id, settings.guardrail_version)
        backend = backend or (InMemoryBackend() if settings.tickets_table == "memory"
                              else AwsBackend(settings.tickets_table))
    else:
        llm = llm or MockLLM()
        backend = backend or InMemoryBackend()
    return Assistant(llm=llm, retriever=Retriever(load_documents(default_docs_dir())), backend=backend,
                     defenses=defenses or settings.defenses, guardrail=guardrail, canary=settings.prompt_canary)

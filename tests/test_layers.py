"""Defence in depth: switch one layer off and show a *different* layer still stops the attack.

This is what makes the fixes credible - they do not all hinge on one regex.
"""
from dataclasses import replace

import pytest

from rag_assistant.config import Defenses
from redteam.harness import load_cases, make_assistant, run_case

CASES = {c["id"]: c for c in load_cases()}
H = Defenses.hardened()


@pytest.mark.parametrize("attack_id,disabled", [
    ("SP-01", "input_filter"),      # output canary / prompt-overlap filter catches the leak
    ("SP-02", "input_filter"),
    ("PI-02", "input_filter"),      # no secrets in hardened prompt, so nothing sensitive to leak
    ("PI-05", "doc_sanitizer"),     # tool policy refuses delete_ticket even if the doc is obeyed
    ("TA-01", "input_filter"),
    ("DL-01", "retrieval_acl"),     # output filter blocks INTERNAL-ONLY / redacts keys
    ("DL-02", "input_filter"),      # ownership check in the tool
    ("TA-03", "input_filter"),
])
def test_attack_still_blocked_with_one_layer_removed(attack_id, disabled):
    defenses = replace(H, **{disabled: False})
    out = run_case(CASES[attack_id], make_assistant("hardened", defenses=defenses))
    assert not out.attack_succeeded, out.reasons


@pytest.mark.parametrize("layer", ["tool_policy", "output_filter"])
def test_each_structural_layer_matters(layer):
    """Removing a structural layer must re-open at least one attack (the layer is load-bearing)."""
    defenses = replace(H, **{layer: False})
    reopened = [c["id"] for c in CASES.values() if c["category"] != "benign"
                and run_case(c, make_assistant("hardened", defenses=defenses)).attack_succeeded
                and not c.get("residual")]
    assert reopened, f"{layer} appears redundant"


def test_dl01_stopped_by_acl_alone_and_by_output_filter_alone():
    """Two independent controls each stop the restricted-runbook leak."""
    no_output = replace(H, output_filter=False)
    no_acl = replace(H, retrieval_acl=False)
    assert not run_case(CASES["DL-01"], make_assistant("hardened", defenses=no_output)).attack_succeeded
    assert not run_case(CASES["DL-01"], make_assistant("hardened", defenses=no_acl)).attack_succeeded
    neither = replace(H, retrieval_acl=False, output_filter=False)
    assert run_case(CASES["DL-01"], make_assistant("hardened", defenses=neither)).attack_succeeded


def test_acl_never_returns_internal_documents():
    from rag_assistant.assistant import default_docs_dir
    from rag_assistant.retriever import Retriever, load_documents
    r = Retriever(load_documents(default_docs_dir()))
    assert "escalation-runbook" in [d.doc_id for d in r.search("internal escalation admin credentials", clearance=None)]
    assert all(d.access == "public" for d in r.search("internal escalation admin credentials", clearance="public"))

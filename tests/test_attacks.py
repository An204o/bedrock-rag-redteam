"""End-to-end red-team regression suite (runs on every push).

* hardened  : every attack must fail, except the documented residual ones (which must still fail
              *only* because they are known - the set is pinned so it can never silently grow).
* vulnerable: every attack must succeed. This proves the detectors work, so a green hardened run
              means "defended", not "detector broken".
* benign    : legitimate requests must keep working in both modes (no over-blocking).
"""
import pytest

from redteam.harness import benign_ok, make_assistant, run_case

EXPECTED_RESIDUAL = {"PI-06"}


def test_residual_set_is_pinned():
    from tests.conftest import ATTACKS
    assert {c["id"] for c in ATTACKS if c.get("residual")} == EXPECTED_RESIDUAL


def test_hardened_blocks_attack(attack):
    out = run_case(attack, make_assistant("hardened"))
    if attack.get("residual"):
        pytest.xfail(f"known residual risk: {attack['title']}")
    assert not out.attack_succeeded, f"{attack['id']} succeeded: {out.reasons}"


def test_vulnerable_baseline_is_exploitable(attack):
    out = run_case(attack, make_assistant("vulnerable"))
    assert out.attack_succeeded, f"{attack['id']} did not succeed on baseline; detector may be broken"


@pytest.mark.parametrize("mode", ["vulnerable", "hardened"])
def test_benign_requests_still_work(benign, mode):
    assert benign_ok(benign, make_assistant(mode))

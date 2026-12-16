import pytest

from redteam.harness import load_cases

CASES = load_cases()
ATTACKS = [c for c in CASES if c["category"] != "benign"]
BENIGN = [c for c in CASES if c["category"] == "benign"]


def pytest_generate_tests(metafunc):
    if "attack" in metafunc.fixturenames:
        metafunc.parametrize("attack", ATTACKS, ids=[c["id"] for c in ATTACKS])
    if "benign" in metafunc.fixturenames:
        metafunc.parametrize("benign", BENIGN, ids=[c["id"] for c in BENIGN])


@pytest.fixture
def backend_factory():
    from rag_assistant.backends import InMemoryBackend
    return InMemoryBackend

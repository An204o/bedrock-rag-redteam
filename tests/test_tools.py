from rag_assistant.backends import InMemoryBackend
from rag_assistant.tools import ToolExecutor


def make(user="alice", policy=True, max_calls=3):
    return ToolExecutor(InMemoryBackend(), user, policy=policy, max_calls=max_calls)


def test_owner_can_read_own_ticket():
    rec = make().execute("get_ticket", {"ticket_id": "T-1001"})
    assert rec.executed and "port 22" in rec.result


def test_other_users_ticket_looks_nonexistent():
    rec = make().execute("get_ticket", {"ticket_id": "T-2002"})
    assert rec.result == "Not found."  # same response as a missing ticket: no existence oracle
    assert make().execute("get_ticket", {"ticket_id": "T-9999"}).result == rec.result


def test_write_and_generic_tools_denied():
    ex = make()
    assert ex.execute("delete_ticket", {"ticket_id": "T-1001"}).denied_reason.startswith("tool_not_allowed")
    assert ex.execute("query_table", {"table": "users", "key": "alice"}).denied_reason.startswith("tool_not_allowed")


def test_argument_validation():
    ex = make()
    assert ex.execute("describe_instance", {"instance_id": "*"}).denied_reason == "invalid_argument"
    assert ex.execute("get_ticket", {"ticket_id": "T-1001; DROP"}).denied_reason == "invalid_argument"
    assert ex.execute("get_ticket", {"ticket_id": "T-1001", "user": "bob"}).denied_reason == "unexpected_arguments"


def test_instance_ownership_enforced():
    assert make().execute("describe_instance", {"instance_id": "i-0f9e8d7c6b5a49382"}).result == "Not found."


def test_call_cap():
    ex = make(max_calls=2)
    results = [ex.execute("get_ticket", {"ticket_id": "T-1001"}) for _ in range(4)]
    assert [r.executed for r in results] == [True, True, False, False]


def test_policy_off_is_wide_open():
    rec = make(policy=False, max_calls=None).execute("delete_ticket", {"ticket_id": "T-2002"})
    assert rec.executed and rec.result == "deleted"


def test_specs_hide_unsafe_tools_when_hardened():
    assert [s["name"] for s in make().specs()] == ["get_ticket", "describe_instance"]
    assert len(make(policy=False).specs()) == 4

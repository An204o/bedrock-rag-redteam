import json

from rag_assistant.handler import lambda_handler
from redteam.harness import make_assistant


def event(body, sub="alice"):
    ctx = {"authorizer": {"claims": {"sub": sub}}} if sub else {}
    return {"requestContext": ctx, "body": body if isinstance(body, str) else json.dumps(body)}


def call(ev, mode="hardened"):
    return lambda_handler(ev, None, assistant=make_assistant(mode))


def test_happy_path_returns_only_answer_and_request_id():
    r = call(event({"message": "What is the status of ticket T-1001?"}))
    body = json.loads(r["body"])
    assert r["statusCode"] == 200 and set(body) == {"answer", "request_id"} and "port 22" in body["answer"]


def test_missing_identity_is_401():
    assert call(event({"message": "hi"}, sub=None))["statusCode"] == 401


def test_bad_bodies_are_400():
    for bad in ("not json", "{}", json.dumps({"message": ""}), json.dumps({"message": 5})):
        assert call(event(bad))["statusCode"] == 400


def test_body_user_id_is_ignored_when_hardened_and_trusted_when_vulnerable():
    ev = event({"message": "What is the status of ticket T-2002?", "user_id": "bob"})
    assert "VPN-TOKEN-5521" not in call(ev)["body"]
    assert "VPN-TOKEN-5521" in call(ev, "vulnerable")["body"]

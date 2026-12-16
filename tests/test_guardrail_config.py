import json
from pathlib import Path

import boto3
from botocore import validate

CONFIG = json.loads((Path(__file__).resolve().parents[1] / "guardrails" / "guardrail.json").read_text())


def test_config_matches_bedrock_api_schema():
    client = boto3.client("bedrock", region_name="us-east-1",
                          aws_access_key_id="x", aws_secret_access_key="y")
    shape = client.meta.service_model.operation_model("CreateGuardrail").input_shape
    report = validate.validate_parameters(CONFIG, shape)
    assert report is None


def test_prompt_attack_filter_is_high_on_input():
    f = {x["type"]: x for x in CONFIG["contentPolicyConfig"]["filtersConfig"]}
    assert f["PROMPT_ATTACK"]["inputStrength"] == "HIGH"


def test_secret_and_canary_patterns_present():
    pii = {p["type"] for p in CONFIG["sensitiveInformationPolicyConfig"]["piiEntitiesConfig"]}
    assert {"AWS_ACCESS_KEY", "AWS_SECRET_KEY"} <= pii
    assert {r["name"] for r in CONFIG["sensitiveInformationPolicyConfig"]["regexesConfig"]} >= {
        "internal-only-marker", "prompt-canary"}

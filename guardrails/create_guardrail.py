"""Create (or update) the Bedrock guardrail from guardrail.json and publish a version.

    python guardrails/create_guardrail.py --region us-east-1
Prints GUARDRAIL_ID / GUARDRAIL_VERSION for the Lambda environment.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import boto3


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--region", default="us-east-1")
    args = ap.parse_args()
    cfg = json.loads(Path(__file__).with_name("guardrail.json").read_text())
    client = boto3.client("bedrock", region_name=args.region)
    guardrail = client.create_guardrail(**cfg)
    version = client.create_guardrail_version(guardrailIdentifier=guardrail["guardrailId"])
    print(f"GUARDRAIL_ID={guardrail['guardrailId']}")
    print(f"GUARDRAIL_VERSION={version['version']}")


if __name__ == "__main__":
    main()

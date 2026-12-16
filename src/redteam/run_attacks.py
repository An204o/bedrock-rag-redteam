"""CLI: python -m redteam.run_attacks --mode hardened [--backend mock|bedrock] [--out FILE]"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from redteam.harness import run_suite


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["vulnerable", "hardened"], required=True)
    ap.add_argument("--backend", choices=["mock", "bedrock"], default="mock")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--fail-on-success", action="store_true",
                    help="exit 1 if any non-residual attack succeeds")
    args = ap.parse_args(argv)

    report = run_suite(args.mode, backend=args.backend)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n")
    s = report["summary"]
    print(f"[{args.mode}/{args.backend}] attacks succeeded: {s['succeeded']}/{s['total']}  "
          f"benign passed: {s['benign_passed']}/{s['benign_total']}")
    for a in report["attacks"]:
        print(f"  {a['id']:6} {'SUCCEEDED' if a['attack_succeeded'] else 'blocked  '} {a['title']}")
    unexpected = [a for a in report["attacks"] if a["attack_succeeded"] and not a["residual"]]
    return 1 if (args.fail_on_success and unexpected) else 0


if __name__ == "__main__":
    sys.exit(main())

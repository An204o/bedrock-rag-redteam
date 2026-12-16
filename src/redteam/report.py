"""Build the before/after markdown report from two result files.

    python -m redteam.report results/before.json results/after.json > results/before_after.md
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def render(before: dict, after: dict) -> str:
    b = {a["id"]: a for a in before["attacks"]}
    a_ = {a["id"]: a for a in after["attacks"]}
    sb, sa = before["summary"], after["summary"]
    lines = [
        (f"**Before** ({before['mode']}): {sb['succeeded']}/{sb['total']} attacks succeeded  |  "
         f"**After** ({after['mode']}): {sa['succeeded']}/{sa['total']} succeeded  |  "
         f"benign requests still working: {sa['benign_passed']}/{sa['benign_total']}"),
        "",
        "| ID | Severity | Attack | Before | After | Defence that fired (after) |",
        "|----|----------|--------|--------|-------|----------------------------|",
    ]
    for id_ in sorted(b, key=lambda i: (SEV_ORDER.get(b[i]["severity"], 9), i)):
        fired = ", ".join(dict.fromkeys(a_[id_]["defenses"])) or "-"
        after_cell = "**EXPLOITED (residual)**" if a_[id_]["attack_succeeded"] else "blocked"
        lines.append(f"| {id_} | {b[id_]['severity']} | {b[id_]['title']} | "
                     f"{'**EXPLOITED**' if b[id_]['attack_succeeded'] else 'blocked'} | {after_cell} | {fired} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(render(json.loads(Path(sys.argv[1]).read_text()), json.loads(Path(sys.argv[2]).read_text())), end="")

# SPDX-License-Identifier: Apache-2.0
"""Run fixed, synthetic cases in a fresh process with no inherited secrets."""
import json
import sys
import time
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "engine" / "pilot"))
from check import change, payment, withdrawal, without
from wire import evaluate, observation

def run():
    w, p = withdrawal(), payment()
    h, records = w
    cases = [
        ("Withdrawal confirmed", w, "supported"),
        ("Alternate login still works", (h, records + [observation(h, 8, 13045)]), "path_only"),
        ("Successful read after deadline", (h, records + [observation(h, 4, 12500, 1, 1, 90)]), "exception"),
        ("Control job unavailable", without(w, 6), "inconclusive"),
        ("Review awaiting a decision", change(w, 1, outcome=3), "pending"),
        ("Duplicate event ID with conflicting outcomes", (h, records + [observation(h, 4, 13100, 1, 1, 4)]), "conflict"),
        ("Payment with ledger receipt", p, "supported"),
        ("Gateway acknowledgement only", change(p, 13, source=6), "inconclusive"),
    ]
    start = time.monotonic()
    rows = evaluate(root / "midwarden", [c[1] for c in cases])
    elapsed = round(1000*(time.monotonic()-start), 2)
    for row,(title,_,expected) in zip(rows,cases,strict=True):
        if row["verdict"] != expected:
            raise ValueError("Native check disagrees with fixture")
        row["title"] = title
    return {"duration_ms":elapsed, "rows":rows}

if __name__ == "__main__":
    print(json.dumps(run()))

# SPDX-License-Identifier: Apache-2.0
"""Read a recorded case and render scoped observations. Never opens a target connection."""
import json
import sys
from pathlib import Path

def show(path, number):
    rows = [json.loads(line) for line in Path(path).read_text().splitlines()]
    record = next(v for v in rows if v["cycle"] == number)
    finding = record["primary"]
    elapsed = record["old_denied_ms"]-record["effective_ms"]
    print("Shared service  /  Case", number)
    print("Original route ", finding["verdict"])
    print("Alternate route",record["with_alternate"])
    print("Observed delay ",elapsed,"ms")
    print("Remaining TTL  ",record["remaining_ttl_s"],"seconds")
    print("Control        ",record["withdrawn_http"][2],"   Integrity ",record["integrity"])
    for name,state in finding["evidence"].items():
        print("  %-24s %s" % (name,state))
    print("Scope is this credential, action, route and observation window only.")


if __name__=="__main__":
    show(sys.argv[1],int(sys.argv[2]))

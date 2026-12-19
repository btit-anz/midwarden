# SPDX-License-Identifier: Apache-2.0
"""Serve only synthetic lab identities. The operator changes the grant. The verifier observes."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time

from lab import require, services
from wire import context, observation, evaluate, encode


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def timestamp_ms():
    return time.time_ns() // 1_000_000


def run(binary, tools, folder, cycles):
    require(1 <= cycles <= 100, "Invalid test size")
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    raw = folder / "frames.bin"
    audit = folder / "observations.jsonl"
    binary = binary.resolve(strict=True)
    native = binary.name == "midwarden"
    require(native or binary.name == "midwarden-compat", "Unknown executable name")
    report = {"start": utc(), "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "build": "native" if native else "compatibility", "planned": cycles,
              "scope": "private network namespace, synthetic data",
              "governance": "midPoint 4.8.16, service assignment via REST",
              "target": "OpenBao 2.7.4, userpass and KV v1",
              "route": "read shared/settlement", "fulfilment": "separate lab operator",
              "completed": 0, "alternate": 0, "resets": 0, "false_support": 0, "seeded": 0}
    with services(tools) as (iga, vault), raw.open("xb") as frames, audit.open("x") as records:
        iga.create()
        report["ids"] = {"agent": iga.agent, "control": iga.job, "role": iga.role}
        for i in range(cycles):
            # Milliseconds in each frame share a UTC origin. Capture service timestamps
            # separately from the operator's readback, with no inferred propagation SLA.
            origin = timestamp_ms() - 1000
            start = time.monotonic_ns()
            def tick():
                t = timestamp_ms() - origin
                elapsed = (time.monotonic_ns() - start) // 1_000_000
                require(abs(t - elapsed - 1000) < 100, "Untrusted clock")
                return t

            name = "agent-" + str(i)
            previous = iga.snapshot(iga.agent)
            require(previous["present"] and iga.present(iga.job), "Grant reset failed")
            vault.grant(name)
            issued = tick()
            agent, ttl = vault.issue(name)
            job, _ = vault.issue("scheduler")
            was = vault.read(agent)
            was_at = tick()
            control = vault.read(job)
            control_at = tick()
            time.sleep(0.01)
            removed = iga.modify("delete")
            readback = tick()
            effective = int(datetime.fromisoformat(removed["modified"]).timestamp()*1000) - origin
            require(control_at < effective <= readback and previous["version"] != removed["version"],
                    "No independent effective timestamp")
            vault.withdraw(name)
            denied = vault.read(agent, True)
            old_at = tick()
            remaining = vault.ttl(agent)
            require(remaining > 0 and old_at < issued + ttl*1000, "Credential could have expired")
            blocked = vault.issue(name, True)
            fresh_at = tick()
            after = vault.read(job)
            matched_at = tick()
            new_job, _ = vault.issue("scheduler")
            vault.read(new_job)
            intact_at = tick()
            # A separate, valid test route is explicitly mapped to the same workload.
            alt, _ = vault.issue("alternate")
            vault.read(alt)
            alt_at = tick()
            h = context(1, i + 1)
            h[12:16] = [effective, effective + 2000, tick() + 1, issued + ttl*1000]
            def event(slot, at, answer=1, reason=1):
                e = observation(h, slot, at, answer, reason)
                e[14] = max(at, tick())
                return e
            approved = event(1, effective)
            approved[13] = readback
            facts = [approved, event(2, was_at), event(3, control_at),
                     event(4, old_at, 2, 2), event(5, fresh_at, 2, 3),
                     event(6, matched_at), event(7, intact_at), event(9, was_at)]
            alternate = event(8, alt_at)
            h[14] = tick() + 1
            base = (h, facts)
            variants = [base, (h, facts + [alternate])]
            # Destructive mutations apply only to copies of recorded evidence.
            for slot, column, value in [(4, 20, 0), (4, 27, 0), (5, 3, 0), (6, 9, h[7]),
                                        (7, 19, 2), (9, 28, 0), (1, 19, 3), (4, 6, h[4]+1)]:
                copy = [e.copy() for e in facts]
                next(e for e in copy if e[0] == slot)[column] = value
                variants.append((h, copy))
            variants.append((h, [f for f in facts if f[0] != 6]))
            expired = h.copy()
            expired[15] = old_at
            variants.append((expired, facts))
            results = evaluate(binary, variants)
            require(results[0]["verdict"] == "supported" and results[1]["verdict"] == "path_only",
                    "Primary or alternate route misclassified")
            require(results[8]["verdict"] == "pending", "Timer started before approval")
            require(all(r["verdict"] in ("inconclusive", "pending") for r in results[2:]),
                    "Seeded evidence failure incorrectly accepted")
            require(evaluate(binary, variants) == results, "Replay differs")
            report["seeded"] += len(variants)-2
            report["alternate"] += 1
            for hh, ff in variants:
                frames.write(encode(hh, ff))
            restored = iga.modify("add")
            require(restored["present"], "Cannot restore the governance fixture")
            vault.grant(name)
            restored_client, _ = vault.issue(name)
            vault.read(restored_client)
            vault.read(job)
            vault.withdraw(name)
            report["resets"] += 1
            record = {"cycle": i+1, "utc_origin_ms": origin, "before": previous,
                      "withdrawn": removed, "restored": restored, "effective_ms": effective,
                      "readback_ms": readback, "old_denied_ms": old_at, "login_blocked_ms": fresh_at,
                      "control_ms": matched_at, "integrity_ms": intact_at, "alternate_ms": alt_at,
                      "remaining_ttl_s": remaining, "baseline_http": [was, control],
                      "withdrawn_http": [denied, blocked, after], "old_reason": "permission denied",
                      "issuer_evidence": "previous login rejected and user absent at issuer",
                      "control_renewed": True, "integrity": "match", "reset_verified": True,
                      "primary": results[0], "with_alternate": results[1]["verdict"],
                      "faults": [r["verdict"] for r in results[2:]]}
            records.write(json.dumps(record, sort_keys=True) + "\n")
            records.flush()
            report["completed"] += 1
            if i == 0 or (i+1) % 5 == 0:
                print("Shared service cycles", i+1, flush=True)
    report["end"] = utc()
    for artifact in [raw, audit]:
        report[artifact.name] = hashlib.sha256(artifact.read_bytes()).hexdigest()
    (folder / "run.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4]))

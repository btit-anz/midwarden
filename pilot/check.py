# SPDX-License-Identifier: Apache-2.0
"""Expected observations and independent checks, never a second production decision path."""
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import itertools
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

from wire import context, observation, evaluate, encode, invoke, guard, SLOTS
from target import generate, digest, canonical, post, valid_receipt, checkpoint, check_journal


def check(condition, label):
    if not condition:
        raise AssertionError(label)


def withdrawal():
    h = context()
    return h, [observation(h,1,10000), observation(h,2,8000), observation(h,3,9000),
               observation(h,4,13000,2,2), observation(h,5,13030,2,3), observation(h,6,13040),
               observation(h,7,13041), observation(h,9,5000)]


def payment():
    h = context(2,102)
    return h, [observation(h,9,5000), observation(h,10,9500), observation(h,11,9800),
               observation(h,12,10000), observation(h,13,10010,1,4), observation(h,14,8000),
               observation(h,15,10000)]


def change(pair, slot, **changes):
    header, facts = deepcopy(pair)
    f = next(x for x in facts if x[0] == slot)
    keys = dict(source=1,grade=2,trusted=3,site=4,case=5,target=6,operation=7,revision=8,
                actor=9,grant=10,action=11,config=12,observed=13,ingested=14,event=15,end=16,
                credential=17,domain=18,outcome=19,reason=20,approver=21,amount=22,currency=23,
                attempt=24,policy=25,object=26,clock=27,owner=28,trust=29,identifier=30,sponsor=31)
    for k,v in changes.items():
        f[keys[k]]=v
    return header, facts


def without(pair,slot):
    return pair[0], [f for f in pair[1] if f[0]!=slot]


def experiments():
    w, p = withdrawal(), payment()
    h, fs = w
    yield "T01 complete",w,"supported"
    yield "T02 pending", change(w,1,outcome=3), "pending"
    yield "T03 complete", w, "supported"
    yield "T04 residual", change(w,4,outcome=1,reason=1), "exception"
    late = observation(h,4,12500,1,1,90)
    yield "T04 lasting breach", (h, fs+[late]), "exception"
    yield "T04 control also missing", (h, without(w,6)[1]+[late]), "exception"
    yield "T04 still issuing", change(w,5,outcome=1,reason=1), "exception"
    yield "T04 before deadline", change(w,4,outcome=1,reason=1,event=11500,observed=11500), "inconclusive"
    yield "T05 alternate", (h,fs+[observation(h,8,13045)]), "path_only"
    yield "T06 expired", (h[:15]+[13000]+h[16:],fs),"inconclusive"
    yield "T06 outage", change(w,4,reason=0),"inconclusive"
    yield "T06 late control", (h[:30]+[1,0],fs),"inconclusive"
    yield "T06 stale", change(w,4,end=h[14]),"inconclusive"
    yield "T06 clock", change(w,4,clock=0),"inconclusive"
    yield "T06 pre-authorisation",change(w,4,observed=9999,event=9999),"inconclusive"
    yield "T06 post-ingest",change(w,4,ingested=12999),"inconclusive"
    yield "T07 alias",change(w,9,actor=100),"inconclusive"
    yield "T07 sponsor",change(w,9,sponsor=100),"inconclusive"
    yield "T08 duplicate", (h, fs+fs), "supported"
    yield "T08 reversed", (h, fs[::-1]), "supported"
    yield "T08 collision", (h, fs+[observation(h,4,13100,1,1,4)]), "conflict"
    for original in (w,p):
        for record in original[1]:
            slot=record[0]
            yield "T16 missing "+SLOTS[slot], without(original,slot), "inconclusive"
            for key in ("site","case","target","operation","revision","actor","grant","action",
                        "credential","domain","amount","currency","attempt","policy","object",
                        "owner","trust","sponsor"):
                yield "T10 "+SLOTS[slot]+"/"+key, change(original,slot,**{key:987654}),"inconclusive"
            for key in ("trusted","identifier","grade","source","clock"):
                yield "T10 "+SLOTS[slot]+"/"+key, change(original,slot,**{key:0}),"inconclusive"
    yield "T16 independent",change(p,11,approver=p[0][7]),"exception"
    yield "T16 initiator",change(p,11,approver=p[0][19]),"exception"
    yield "T16 prior revision",change(p,11,revision=1),"inconclusive"
    yield "T16 after commit",change(p,11,event=10011,observed=10011,ingested=10011),"inconclusive"
    yield "T16 duty failure",change(p,11,outcome=2,reason=2),"exception"
    yield "T16 violation survives a gap",without(change(p,11,outcome=2,reason=2),10),"exception"
    yield "T16 no receipt no inference",without(change(p,11,outcome=2,reason=2),13),"inconclusive"
    yield "T18 real binding",p,"supported"
    yield "T18 gateway",change(p,13,source=6),"inconclusive"
    yield "T18 gateway HTTP success",change(p,13,reason=1),"inconclusive"
    yield "T18 weak proof",change(p,13,grade=3),"inconclusive"
    yield "T18 contradictory receipts",(p[0],p[1]+[observation(p[0],13,10022,2,5,42)]),"conflict"
    yield "T20 configuration change",change(p,15,config=72),"exception"
    yield "T20 unreadable config",change(p,15,config=0),"inconclusive"

    # Every combination of four-valued assertions over five required inputs.
    # Oracle tests a safety invariant independently of the case categorisation.
    for states in itertools.product(range(4),repeat=5):
        candidates = [f for f in p[1] if f[0] in (12,13)]
        for slot,value in zip((9,10,11,14,15),states):
            e=next(f for f in p[1] if f[0]==slot)
            if value in (1,3):
                candidates.append(e)
            if value in (2,3):
                negative=e.copy()
                negative[19:21]=[2,2]
                negative[30]+=40
                candidates.append(negative)
        yield "T16 lattice "+"".join(map(str,states)),(p[0],candidates),(
                "supported" if all(x==1 for x in states) else "!positive")


def run(binary, folder):
    folder=Path(folder)
    folder.mkdir(mode=0o700,parents=True,exist_ok=False)
    checks=list(experiments())
    cases=[row[1] for row in checks]
    raw=b"".join(encode(*case) for case in cases)
    outputs=evaluate(binary,cases)
    check(outputs == evaluate(binary,cases),"Inconsistent replay")
    for (name,pair,expected),result in zip(checks,outputs):
        verdict=result["verdict"]
        check(verdict not in ("supported","path_only") if expected=="!positive"
              else verdict==expected,(name,expected,result))
        if name=="T04 lasting breach":
            check(result["last_success_ms"]==12500 and result["first_denial_ms"]==13000,
                  "Cannot recover observation window")
    sample=encode(*cases[0])
    for malformed in (b"",sample[:-1],sample+sample[:128],b"x"*128,sample+b"z",b"x"*4194305):
        test=invoke(binary,malformed,check=False)
        check(test.returncode!=0 and not test.stdout, "Malformed frame yielded results")
    with tempfile.TemporaryDirectory() as t:
        directory=Path(t)
        # Run guard probes in a separate child without network endpoints.
        probe = """import errno,socket,sys
for attempt in [lambda:socket.socket(),lambda:open(sys.argv[1],"wb")]:
 try:attempt()
 except PermissionError as e:
  if e.errno!=errno.EPERM:raise
 else:raise RuntimeError("worker gained a side effect")
"""
        subprocess.run([sys.executable,"-B","-c",probe,str(directory/"no-write")],
                       check=True, preexec_fn=guard,timeout=10,env={})
        check(not (directory/"no-write").exists(),"Unexpected worker mutation")
        target_key, target_pub=generate(directory,"target")
        seal_key, seal_pub=generate(directory,"anchor")
        _, next_pub=generate(directory,"next")
        h, fs=payment()
        db=directory/"payments.sqlite"
        try:
            post(db,target_key,h,interrupt=True)
        except InterruptedError:
            pass
        with sqlite3.connect(db) as con:
            check(con.execute("SELECT count(*) FROM ledger").fetchone()==(0,), "Unreceipted write")
        signed=post(db,target_key,h)
        check(post(db,target_key,h)==signed,"Retry changed receipt")
        newer=h.copy()
        newer[6]+=1
        try:
            post(db,target_key,newer)
        except ValueError:
            pass
        else:
            raise AssertionError("Reused operation id across revisions")
        other=h.copy()
        other[18]+=1
        foreign=post(db,target_key,other)
        check(valid_receipt(signed,h,target_pub) and not valid_receipt(foreign,h,target_pub)
              and not valid_receipt(signed,newer,target_pub), "Invalid operation binding")
        check(not valid_receipt(signed,h,next_pub) and valid_receipt(signed,h,target_pub),
              "Lost historical verification after key rotation")
        with sqlite3.connect(db) as con:
            check(con.execute("SELECT count(*) FROM ledger").fetchone()==(2,), "Duplicate effect")
            check(con.execute("SELECT count(*) FROM receipts").fetchone()==(2,), "Receipt mismatch")
        tampered=deepcopy(signed)
        tampered["payload"]["amount_minor"]+=1
        check(not valid_receipt(tampered,h,target_pub),"Undetected alteration")
        # Ingest assigns the receipt grade only after independent validation.
        evaluations=[]
        for candidate in [signed,foreign,tampered,None]:
            valid = candidate is not None and valid_receipt(candidate,h,target_pub)
            evaluations.append(change((h,fs),13,trusted=int(valid),grade=4 if valid else 0))
        records=evaluate(binary,evaluations)
        check([r["verdict"] for r in records]==["supported"]+["inconclusive"]*3,"Issuer check")
        journal=[{"issuer":"payments-lab","key":digest(target_pub),
                  "verified":True,"receipt":signed}, *records]
        anchor=checkpoint(journal,seal_key)
        check(check_journal(journal,anchor,seal_pub),"Invalid genuine checkpoint")
        check(not check_journal(journal[:-1],anchor,seal_pub),"Truncated journal accepted")
        check(not check_journal(journal[::-1],anchor,seal_pub),"Reordered journal accepted")
        altered=deepcopy(journal)
        altered[0]["verified"]=False
        check(not check_journal(altered,anchor,seal_pub),"Changed journal accepted")
        (folder/"journal.json").write_bytes(canonical(journal))
        (folder/"checkpoint.json").write_bytes(canonical(anchor))
        (folder/"anchor.pub").write_bytes(seal_pub)
        (folder/"target.pub").write_bytes(target_pub)
    summary={"date":datetime.now(timezone.utc).isoformat(),
             "worker":Path(binary).name,"sha256":digest(Path(binary).read_bytes()),
             "vectors":len(cases),"failures":0,"lattice":1024,
             "malformed_rejected":6,"replay":"identical",
             "groups":dict(Counter(k.split()[0] for k,_,_ in checks)),
             "decisions":dict(Counter(d["verdict"] for d in outputs)),
             "frames_sha256":digest(raw),
             "outcomes_sha256":digest(canonical(outputs)),
             "receipt_gate": [r["verdict"] for r in records],
             "target":"SQLite, 2 domains, 2 commits, 2 receipts, retry deduplicated",
             "checkpoint":"signature, alteration, truncation, reorder tested",
             "process_guard":"socket creation and file writes denied"}
    (folder/"suite.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary))


if __name__=="__main__":
    run(sys.argv[1],sys.argv[2])

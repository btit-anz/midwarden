# SPDX-License-Identifier: Apache-2.0
"""Compare executable output for the same authorised redacted replay files."""
import hashlib
import json
from pathlib import Path
import sys
from wire import WORD, invoke, evaluate


def require(test, message):
    if not test:
        raise ValueError(message)


def replay(native, comparison, folder, late):
    root=Path(folder)
    expected=json.loads((root/"run.json").read_text())
    data=(root/"frames.bin").read_bytes()
    obs=(root/"observations.jsonl").read_bytes()
    require(hashlib.sha256(data).hexdigest()==expected["frames.bin"],"Incorrect frame digest")
    require(hashlib.sha256(obs).hexdigest()==expected["observations.jsonl"],"Incorrect observation digest")
    require(len(obs.splitlines())==expected["completed"]==expected["planned"],"Unfinished run")
    def parse(data):
        i=0
        cases=[]
        while i < len(data):
            row=WORD.unpack_from(data,i)
            i+=128
            require(row[31]<=128,"Bad record count")
            fs=[WORD.unpack_from(data,i+j*128) for j in range(row[31])]
            i+=128*row[31]
            cases.append((row,fs))
        return cases
    vectors=parse(data)
    require(len(vectors)==12*expected["completed"],"Unexpected scenario count")
    extra=Path(late).read_bytes()
    require(len(parse(extra))==2,"Expected both late-access orderings")
    raw=data+extra
    candidate=invoke(native,raw).stdout
    previous=invoke(comparison,raw).stdout
    require(candidate==previous,"Binary outputs differ")
    outcomes=evaluate(native,vectors+parse(extra))
    for i,line in enumerate(obs.splitlines()):
        case=json.loads(line)
        require(case["reset_verified"] and case["cycle"]==i+1,"Missing reset")
        block=outcomes[i*12:i*12+12]
        require(block[0]==case["primary"] and block[1]["verdict"]==case["with_alternate"]=="path_only",
                "Historical finding changed")
        require([r["verdict"] for r in block[2:]]==case["faults"],"Fault result changed")
    require(all(r["verdict"]=="exception" and r["late_access"] for r in outcomes[-2:]),
            "Late access lost")
    print(json.dumps({"comparison":"byte-identical","frames":len(outcomes),
                      "sha256":hashlib.sha256(candidate).hexdigest(),
                      "candidate":Path(native).name,"control":Path(comparison).name}))


if __name__=="__main__":
    replay(*sys.argv[1:])

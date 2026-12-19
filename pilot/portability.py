# SPDX-License-Identifier: Apache-2.0
"""Exercise fixture mappings without claiming vendor or protocol conformance."""
import itertools
import json
import sys
from check import withdrawal, check
from target import canonical,digest
from wire import evaluate


def link(provider, subject, claims):
    # Link tables belong to the deployment. A matching name is insufficient.
    table={("id-a","agent-a"):(41,"owner"),("id-b","spn-7"):(41,"custodian")}
    if (provider,subject) not in table:
        return None
    principal,field=table[(provider,subject)]
    if claims.get(field)!="sponsor-1":
        return None
    return principal,91


def assignment(provider,event):
    if provider=="services":
        if event["oid"]!="s1" or event.get("version")!="2":
            return None
        before=[r["targetRef"]["oid"] for r in event["before"]["assignment"]]
        after=[r["targetRef"]["oid"] for r in event["after"]["assignment"]]
        return (51,event["effective"]) if before==["p1"] and after==[] else None
    if provider=="review":
        if event.get("state")!="FINAL" or event.get("entitlement")!="access-a":
            return None
        if event["schema"]==1:
            return (51,event["when"])
        if event["schema"]==2 and event.get("scope")=="single":
            return (51,event["effectiveMs"])
    return None


def normalise(provider,source,idp,claims):
    header,rows=withdrawal()
    result=assignment(provider,source)
    identity=link(idp,claims.get("sub",claims.get("subject")),claims)
    # The input is a pre-recorded synthetic service trace. Bind the decision
    # and identity slots separately. No mapping may invent an owner.
    output=[f for f in rows if f[0] not in (1,9)]
    for f in rows:
        if f[0]==1 and result:
            f[10]=result[0]
            f[13]=f[14]=f[15]=result[1]
            output.append(f)
        if f[0]==9 and identity:
            f[9],f[28]=identity
            output.append(f)
    lineage=digest(canonical([provider,source,idp,claims]))
    return (header,output),lineage


def run(binary):
    igas={"services":{"oid":"s1","version":"2","effective":10000,
           "before":{"assignment":[{"targetRef":{"oid":"p1"}}]},"after":{"assignment":[]}},
          "review":{"schema":1,"when":10000,"entitlement":"access-a","state":"FINAL"}}
    ids={"id-a":{"sub":"agent-a","owner":"sponsor-1"},
         "id-b":{"subject":"spn-7","custodian":"sponsor-1"}}
    cases=[]
    for provider,idp in itertools.product(igas,ids):
        good=ids[idp]
        missing={k:v for k,v in good.items() if k not in ("owner","custodian")}
        for claims in [good,missing]:
            cases.append(normalise(provider,igas[provider],idp,claims))
    # New major form moves the timestamp. Multi-grant semantics have no lossless v1 view.
    for scope in ("single","multi"):
        revised={"schema":2,"effectiveMs":10000,"state":"FINAL","entitlement":"access-a","scope":scope}
        cases.append(normalise("review",revised,"id-a",ids["id-a"]))
    frames,origins=zip(*cases)
    check(len(set(origins))==10,"Lineage collapsed")
    results=evaluate(binary,frames)
    check(all(record==results[0] for record in results[::2]),"Different semantics")
    check([row["verdict"] for row in results]==["supported","inconclusive"]*5,"Missing owner or lossy projection")
    result={"mapping_pairs":4,"missing_owner_cases":4,"migration_cases":2,
            "different_lineages":len(set(origins)), "evidence":"fixture mapping only",
            "live_second_iga":False,"live_identity_provider_pair":False}
    print(json.dumps(result))
    return result


if __name__=="__main__":
    run(sys.argv[1])

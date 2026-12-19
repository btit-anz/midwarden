# SPDX-License-Identifier: Apache-2.0
"""Use dedicated read-only logins, test source scoping and deliberately delay lab fulfilment."""
import base64
from pathlib import Path
import json
import string
import secrets
import subprocess
import sys
import time
import uuid
from datetime import datetime
from lab import services, request, require, BAO, MP, SHARED
from wire import context,observation,evaluate,encode


def collect(params):
    proc=subprocess.run([sys.executable,"-B",Path(__file__).with_name("collector.py")],
                        env={"LANG":"C.UTF-8"},text=True,input=json.dumps(params),
                        capture_output=True,timeout=20,cwd="/")
    if proc.returncode:
        raise RuntimeError("Connector failed",proc.stderr.splitlines()[-1][:130])
    return json.loads(proc.stdout)


def scope(iga,vault,name):
    role = str(uuid.uuid4())
    prefix="http://midpoint.evolveum.com/xml/ns/public/security/authorization-"
    iga.call("POST","roles",{"role":{"oid":role, "name":"sample-reader", "authorization":[
        {"action":[prefix+"rest-3#getObject"]},
        {"action":[prefix+"model-3#get"], "object":[{"type":"http://midpoint.evolveum.com/xml/ns/public/common/common-3#ServiceType"}]}
    ]}})
    # The disposable distribution enforces a 14-character maximum.
    while True:
        secret = "".join(secrets.choice(string.ascii_letters+string.digits) for _ in range(13))+"!"
        if any(c.isupper() for c in secret) and any(c.islower() for c in secret) and any(c.isdigit() for c in secret):
            break
    user = str(uuid.uuid4())
    iga.call("POST","users",{"user":{"oid":user,"name":"sample-collector","fullName":"Fixture Collector",
        "givenName":"Fixture","familyName":"Collector"}})
    iga.call("PATCH","users/"+user,{"objectModification":{"itemDelta":{"modificationType":"replace",
        "path":"credentials/password/value","value":{"clearValue":secret}}}})
    iga.call("PATCH","users/"+user,{"objectModification":{"itemDelta":{"modificationType":"add",
        "path":"assignment","value":{"targetRef":{"oid":role,"type":"RoleType"}}}}})
    auth={"Authorization":"Basic "+base64.b64encode(("sample-collector:"+secret).encode()).decode()}
    governance={"source":"governance","service":iga.agent,"role":iga.role,"auth":auth}
    before = collect(governance)
    require(before["assignment_ids"]==[iga.snapshot(iga.agent)["id"]], "Wrong assignment")
    print("Scoped read succeeded",flush=True)
    cross,_ = request(MP,"GET","/midpoint/ws/rest/roles/"+role,headers=auth)
    write,_ = request(MP,"PATCH","/midpoint/ws/rest/services/"+iga.agent,{"objectModification":{
        "itemDelta":{"modificationType":"replace","path":"description","value":"fixture"}}},auth)
    require(cross in (403,404) and write==403,("IGA permission checks",cross,write))
    vault.api("PUT","sys/policies/acl/observer",{"policy":'path "sys/policies/acl/'+name+'" { capabilities = ["read"] }'})
    _, response = vault.api("POST","auth/token/create",{"policies":["observer"],"ttl":"3m","no_default_policy":True})
    token=response["auth"]["client_token"]
    issuer={"source":"issuer","name":name,"auth":{"X-Vault-Token":token}}
    require(not collect(issuer)["deny_present"],"unexpected policy")
    hidden,_=vault.api("GET",SHARED,token=token,expected=(403,))
    other,_=vault.api("GET","sys/policies/acl/scheduler",token=token,expected=(403,))
    denied,_=vault.api("PUT","sys/policies/acl/observer-check",{"policy":vault.policy},token=token,expected=(403,))
    return governance,issuer,{"governance_other_type":cross,"governance_write":write,
                              "vault_payload":hidden,"vault_other_policy":other,"vault_write":denied}


def qualify(binary,tools,output):
    output.mkdir(parents=True,mode=0o700,exist_ok=False)
    origin = time.time_ns()//1000000 - 1000
    def tick():
        return time.time_ns()//1000000-origin
    with services(tools) as (iga,vault):
        iga.create()
        name="agent-77"
        vault.grant(name)
        governance,issuer,checks = scope(iga,vault,name)
        issue_at=tick()
        old,ttl=vault.issue(name)
        job,_=vault.issue("scheduler")
        vault.read(old)
        first=tick()
        vault.read(job)
        second=tick()
        time.sleep(.02)
        removed=iga.modify("delete")
        decision=collect(governance)
        require(not decision["assignment_ids"],"Collector still sees assignment")
        effective=int(datetime.fromisoformat(removed["modified"]).timestamp()*1000)-origin
        deadline=effective+1000
        time.sleep(max(0, (deadline+125-tick())/1000))
        vault.read(old)
        late=tick()
        require(late>deadline,"No late access")
        vault.withdraw(name)
        require(collect(issuer)["deny_present"],"Policy did not change")
        vault.read(old,True)
        blocked=tick()
        require(vault.ttl(old)>0,"Expired token")
        vault.issue(name,True)
        fresh=tick()
        vault.read(job)
        control=tick()
        h=context(1,77)
        h[12:16]=[effective,deadline,tick()+1,issue_at+ttl*1000]
        def obs(*args):
            return observation(h,*args)
        fs=[obs(1,effective),obs(2,first),obs(3,second),obs(9,first),
            obs(4,late,1,1,91),obs(4,blocked,2,2),obs(5,fresh,2,3),obs(6,control),obs(7,control)]
        cases=[(h,fs),(h,fs[::-1])]
        outcomes=evaluate(binary,cases)
        require(all(r["verdict"]=="exception" and r["late_access"] and
                    r["last_success_ms"]==late and r["first_denial_ms"]==blocked for r in outcomes),
                "Later denial hid a breach")
        iga.modify("add")
        require(collect(governance)["assignment_ids"],"No reset grant")
        vault.grant(name)
        vault.read(vault.issue(name)[0])
        result={"denied":checks,"operator":"fixture only","origin_ms":origin,"withdrawal":effective,
                "deadline":deadline,"late_read":late,"first_denied":blocked,
                "after_denial":outcomes[0]["verdict"],"reordered":outcomes[1]["verdict"],
                "reset":True,"collector":"two scoped subprocesses"}
        (output/"scoping.json").write_text(json.dumps(result,indent=2)+"\n")
        (output/"late.bin").write_bytes(b"".join(encode(*c) for c in cases))
        print(json.dumps(result),flush=True)


if __name__=="__main__":
    qualify(Path(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]))

# SPDX-License-Identifier: Apache-2.0
"""Exercise the WIT boundary on a pinned local fixture. No remote plugin resolver."""
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from target import canonical, digest, generate, sign, verifies
from wire import guard


WASMTIME = "350f6263d388ba8ecfbdaa4e5cdd1d8bf6e4701ef77d4edd494292e142cacf61"
ROOT = Path(__file__).resolve().parents[1] / "conformance"


def must(value, why):
    if not value:
        raise ValueError(why)


def descriptor(media, data):
    return {"mediaType":media,"digest":"sha256:"+digest(data),"size":len(data)}


def bundle(body, key, attributes=None):
    config={"world":"midwarden:governance/transform@1.1.0","type":"core.binding.v1",
            "host_api":">=1.1.0 <2.0.0","requires":["canonical-json","no-effects"],
            "implements":{"spec":"fixture","revision":"1","status":"experimental"},
            "wit":digest((ROOT/"transform.wit").read_bytes()),"fixtures":["identity-v1"],
            "imports":[],"fuel":20000,"max_bytes":1024}
    config.update(attributes or {})
    meta=canonical(config)
    manifest=canonical({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
              "artifactType":"application/vnd.midwarden.test.component.v1",
              "config":descriptor("application/vnd.midwarden.config.v1+json",meta),
              "layers":[descriptor("application/vnd.midwarden.component.wat",body)]})
    sig=sign(key,b"mw.oci.1\0"+manifest)
    return body,meta,manifest,sig


def load(pack,public,expected):
    body,meta,manifest,sig=pack
    must(digest(manifest)==expected and verifies(public,b"mw.oci.1\0"+manifest,sig),"signer or digest")
    d=json.loads(manifest)
    must(d["schemaVersion"]==2 and d["config"]==descriptor("application/vnd.midwarden.config.v1+json",meta)
         and d["layers"]==[descriptor("application/vnd.midwarden.component.wat",body)],"content")
    cfg=json.loads(meta)
    must(cfg["world"]=="midwarden:governance/transform@1.1.0" and
         cfg["wit"]==digest((ROOT/"transform.wit").read_bytes()),"ABI")
    # The initial host offers precisely one tested range.
    must(cfg["host_api"]==">=1.1.0 <2.0.0" and cfg["requires"]==["canonical-json","no-effects"],
         "capabilities")
    must(not cfg["imports"] and cfg["fixtures"]==["identity-v1"] and
         cfg["type"]=="core.binding.v1" and cfg["max_bytes"]==1024 and cfg["fuel"]==20000,"limits")
    return body


def invoke_component(runtime,body,event):
    source=canonical(event)
    must(len(source)<=1024,"oversize input")
    call="evaluate("+json.dumps(list(source))+")"
    with tempfile.TemporaryDirectory() as td:
        path=Path(td,"component.wat")
        path.write_bytes(body)
        proc=subprocess.run([runtime,"run","-C","cache=n","-S","cli=n","-W","fuel=20000","-W","max-memory-size=65536",
                             "-W","max-wasm-stack=131072","--invoke",call,path],
                             capture_output=True,timeout=5,env={"LANG":"C","RAYON_NUM_THREADS":"1"},
                             cwd=td,preexec_fn=lambda:guard(runtime_signal_pipe=True))
    if proc.returncode:
        err = proc.stderr.decode(errors="replace").lower()
        if "fuel" in err:
            raise ValueError("fuel exhausted")
        if "import" in err:
            raise ValueError("import denied")
        if "unreachable" in err:
            raise ValueError("trap")
        raise RuntimeError(err[:400])
    must(len(proc.stdout)<=5200,"oversize output")
    raw=proc.stdout.decode().strip()
    must(raw.startswith("ok([") and raw.endswith("])"),"invalid result")
    value=bytes(ast.literal_eval(raw[3:-1]))
    must(len(value)<=1024 and value==source,"output contract")
    return json.loads(value)


def run(tool,folder):
    runtime=Path(tool).resolve(strict=True)
    must(digest(runtime.read_bytes())==WASMTIME,"unexpected runtime")
    result={"host":"1.1.0","runtime_sha256":WASMTIME,"rejected":[]}
    output=Path(folder)
    output.mkdir(parents=True,exist_ok=False)
    fixture=(ROOT/"roundtrip.wat").read_bytes()
    event={"type":"core.binding.v1","site":"lab","source":"subject-2","scope":"s1","reference":"ex-1",
           "effective":8,"observed":9,"ingested":10,"payload":{"owner":"synthetic"}}
    with tempfile.TemporaryDirectory() as td:
        key,public=generate(td,"signer")
        _,stranger=generate(td,"untrusted")
        pack=bundle(fixture,key)
        pin=digest(pack[2])
        body=load(pack,public,pin)
        must(invoke_component(runtime,body,event)==event,"identity failed")
        result["manifest_sha256"]=pin
        result["roundtrip"]="matched"
        def reject(label,fn,wanted):
            try:
                fn()
            except ValueError as err:
                must(str(err)==wanted,(label,str(err),wanted))
                result["rejected"].append(label)
            else:
                raise AssertionError(label)
        reject("signer",lambda:load(pack,stranger,pin),"signer or digest")
        reject("pin",lambda:load(pack,public,"unapproved"),"signer or digest")
        reject("body",lambda:load((b"changed",*pack[1:]),public,pin),"content")
        for attr,change,reason in [("host_api","2.0","capabilities"),("requires",["network"],"capabilities"),
                                   ("fixtures",[],"limits"),("world","other","ABI"),("imports",["clock"],"limits")]:
            mutated=bundle(fixture,key,{attr:change})
            reject(attr,lambda:load(mutated,public,digest(mutated[2])),reason)
        reject("large input",lambda:invoke_component(runtime,body,{"payload":"z"*2048}),"oversize input")
        for label,patch,reason in [("trap",b"unreachable","trap"),
                    ("budget",b"(loop $forever (br $forever))","fuel exhausted"),
                    ("mutate",b"local.get $ptr i32.const 0 i32.store8","output contract"),
                    ("oversized",b"i32.const 1025 local.set $len","output contract")]:
            mod=fixture.replace(b"i32.const 0 i32.const 0 i32.store",patch+b" i32.const 0 i32.const 0 i32.store")
            reject(label,lambda:invoke_component(runtime,mod,event),reason)
        imported=fixture.replace(b"(component\n",b'(component\n  (import "ungranted" (func))\n')
        reject("undeclared import",lambda:invoke_component(runtime,imported,event),"import denied")
        (output/"manifest.json").write_bytes(pack[2])
        (output/"manifest.sig").write_text(pack[3])
        (output/"config.json").write_bytes(pack[1])
        (output/"signer.pub").write_bytes(public)
    (output/"results.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))


if __name__=="__main__":
    run(sys.argv[1],sys.argv[2])

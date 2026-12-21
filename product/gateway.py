# SPDX-License-Identifier: Apache-2.0
"""Run on the agent host under its own account. Needs no administrative credential."""
import os,sys,json,hashlib,stat,urllib.request,urllib.parse,urllib.error
from pathlib import Path
from uuid import uuid4

def unique(pairs):
    if len(dict(pairs))!=len(pairs):raise ValueError()
    return dict(pairs)

def invoke(cfg,run,ref,args):
    op=cfg['binding'].copy()
    op.update(run=run,request=ref,arguments=args)
    if 'subjectTokenFile' in cfg:
        op['subjectToken']=private(cfg['subjectTokenFile']).strip()
    if 'actorTokenFile' in cfg:
        op['actorToken']=private(cfg['actorTokenFile']).strip()
    url=cfg['url']
    target=urllib.parse.urlsplit(url)
    if not (target.scheme=='https' or target.scheme=='http' and target.hostname=='127.0.0.1'):raise ValueError()
    if target.username or target.query or target.fragment or target.path!='/invoke':raise ValueError()
    request=urllib.request.Request(url,json.dumps(op,allow_nan=False).encode(),
        headers={'Content-Type':'application/json','Authorization':'Bearer '+private(cfg['credentialFile']).strip()})
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**kw):return None
    client=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect)
    with client.open(request,timeout=45) as response:
        content=response.read(4194305)
        if len(content)>4194304:raise ValueError()
        answer=json.loads(content,object_pairs_hook=unique)
        if answer.get('decision') is not True or 'result' not in answer:raise ValueError()
        return answer['result']

def private(file):
    p=Path(file)
    meta=p.lstat()
    if meta.st_uid!=os.getuid() or meta.st_mode&0o077 or not stat.S_ISREG(meta.st_mode):
        raise ValueError('Use an owner-only regular file')
    return p.read_text()

def main():
    cfg=json.loads(private(sys.argv[1]),object_pairs_hook=unique)
    tool=cfg['tool']
    fingerprint=hashlib.sha256(json.dumps(tool,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    if fingerprint!=cfg['binding']['schema'] or tool['name']!=cfg['binding']['tool']:
        raise ValueError('Tool definition changed')
    run=cfg.get('run',uuid4().hex)
    phase=0
    for line in sys.stdin.buffer:
        ref=None
        try:
            if len(line)>1048576:raise ValueError()
            data=json.loads(line,object_pairs_hook=unique)
            if data['jsonrpc']!='2.0':raise ValueError()
            method=data['method']
            if 'id' not in data:
                if method=='notifications/initialized' and phase==1:phase=2
                continue
            ref=data['id']
            if type(ref) not in (int,str):raise ValueError()
            if method=='initialize' and phase==0:
                phase=1
                v=data['params'].get('protocolVersion')
                result=dict(protocolVersion=v if v in ('2025-11-25','2025-06-18','2025-03-26') else '2025-11-25',
                    serverInfo={'name':'midwarden-gateway','version':'0.6.0'},capabilities={'tools':{}},
                    instructions='Requests must match the approved task. Run identifier '+run)
            elif method=='ping':result={}
            elif phase==2 and method=='tools/list':result=dict(tools=[tool])
            elif phase==2 and method=='tools/call' and data['params']['name']==tool['name']:
                result=invoke(cfg,run,str(ref),data['params'].get('arguments',{}))
            else:raise ValueError()
            response=dict(jsonrpc='2.0',id=ref,result=result)
        except Exception:
            response=dict(jsonrpc='2.0',id=ref,error=dict(code=-32001,message='Request refused or unconfirmed. Inspect the task before retrying.'))
        print(json.dumps(response,allow_nan=False),flush=True)

if __name__=='__main__':main()

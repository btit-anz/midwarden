# SPDX-License-Identifier: Apache-2.0
"""Operate the local service without putting tokens on the command line."""
import argparse, os, sys, fcntl, secrets, json, sqlite3, shutil
from pathlib import Path
from urllib.parse import urlsplit
import requests
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'webadmin'))
import kernel as k
from contract import canonical, loads, ident, require
import protocols
state=Path(os.environ['MW_STATE'])
cfg=loads((state/'config.json').read_text())
path=state/'governance.json'
settings=loads(path.read_text())

def snapshot(folder):
    folder.mkdir(mode=0o700,parents=False,exist_ok=False)
    with sqlite3.connect((state/'admin.sqlite').as_uri()+'?mode=ro',uri=True) as src,sqlite3.connect(folder/'admin.sqlite') as dest:
        src.backup(dest)
        require(dest.execute('PRAGMA integrity_check').fetchone()==('ok',))
        dest.row_factory=sqlite3.Row
        result=k.verify(dest)
        dest.execute("DELETE FROM sessions")
    for name in ('config.json','governance.json'):shutil.copy2(state/name,folder/name)
    print(canonical(result))

def client(endpoint,token,data):
    url='http://127.0.0.1:'+str(cfg['port'])+endpoint
    with requests.Session() as http:
        http.trust_env=False
        headers={'Authorization':'Bearer '+token,'Host':urlsplit(cfg['url']).netloc}
        r=http.post(url,json=data,headers=headers,timeout=45,allow_redirects=False)
        if r.status_code!=200:raise ValueError('operation refused: '+str(r.status_code))
        return r.json()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--as-user',default='operator')
    modes=p.add_subparsers(dest='cmd',required=True)
    modes.add_parser('backup').add_argument('directory',type=Path)
    modes.add_parser('inspect-tools').add_argument('route')
    modes.add_parser('mcp')
    modes.add_parser('maintenance')
    api=modes.add_parser('api')
    api.add_argument('operation')
    api.add_argument('--input',action='store_true',help='read JSON from stdin')
    add=modes.add_parser('principal')
    add.add_argument('name')
    add.add_argument('role',choices=['reader','reviewer','owner','policy','source','admin'])
    args=p.parse_args()
    if args.cmd=='backup':return snapshot(args.directory)
    if args.cmd=='inspect-tools':
        print(canonical(protocols.rpc(settings['routes'][args.route]['mcp'])[0]))
        return
    if args.cmd=='principal':
        with (state/'config.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            conf=loads(path.read_text())
            name=ident(args.name)
            require(name not in conf['principals'] and name not in ('local-admin','host','scim') and not name.startswith('sso-'))
            conf['principals'][name]=dict(role=args.role,token=secrets.token_urlsafe(40))
            tmp=state/('settings.'+secrets.token_hex(10))
            with tmp.open('x') as file:json.dump(conf,file,indent=2)
            tmp.replace(path)
            print('Principal added. Deliver its token privately and restart the service.')
        return
    if args.cmd=='maintenance':
        token=settings['principals']['operator']['token']
        result=client('/api/v1/maintain',token,{})
        if settings.get('scim',{}).get('autoRefresh') is True:
            result['directory']=client('/api/v1/sync-scim',token,{})
        summary=client('/api/v1/summary',token,{})
        print(canonical(dict(held=len(result['held']),integrity=result['integrity']['valid'],summary=summary)))
        if summary['source_shortfalls'] or summary['critical'] or summary['current']!=summary['sources']:sys.exit(2)
        return
    if args.cmd=='mcp':
        token=settings['principals']['reader']['token']
        for line in sys.stdin:
            ref=None
            try:
                require(len(line)<=1048576)
                data=loads(line)
                ref=data.get('id')
                if ref is None:continue
                reply=client('/mcp',token,data)
            except Exception:reply=dict(jsonrpc='2.0',id=ref,error=dict(code=-32603,message='Request failed'))
            print(canonical(reply),flush=True)
        return
    data=loads(sys.stdin.read()) if args.input else {}
    token=settings['principals'][args.as_user]['token']
    op=ident(args.operation)
    if op=='rotate' and sys.stdout.isatty():p.error('Redirect the one-time credential to a protected file')
    print(canonical(client('/api/v1/'+op,token,data)))
if __name__=='__main__':main()

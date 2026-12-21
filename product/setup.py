# SPDX-License-Identifier: Apache-2.0
import os,sys,json,sqlite3,secrets,shutil
from pathlib import Path
state=Path(os.environ['MW_STATE'])
pin,folder=sys.argv[1:]
port=int(os.environ.get('MW_PORT',8787))
if not 1024<=port<=65535:raise SystemExit('Choose a nonprivileged TCP port')
cfg=state/'config.json'
settings=state/'governance.json'
for f in (cfg,settings,state/'admin.sqlite'):
    if f.is_symlink() or f.exists() and (f.stat().st_mode & 0o077 or f.stat().st_uid!=os.getuid()):
        raise SystemExit('Expected private regular files in state directory')
    if f.exists() and f.suffix=='.json':shutil.copy2(f,folder)
if (state/'admin.sqlite').exists():
    with sqlite3.connect(state/'admin.sqlite') as c,sqlite3.connect(Path(folder)/'admin.sqlite') as dst:
        c.backup(dst)
        if dst.execute('PRAGMA integrity_check').fetchone()!=('ok',):raise SystemExit('Backup failed')
if cfg.exists():
    conf=json.loads(cfg.read_text())
    if conf.get('worker_sha256') not in (pin,'edda5e933a866ae28c23205ccbfcc448035663bf4a44c170040f027613718b1c'):
        raise SystemExit('Existing worker pin is unknown. Keep the old release and review before upgrading.')
    if conf['worker_sha256']!=pin:conf['session_key']=secrets.token_urlsafe(48)
else:
    conf=dict(url=f'http://127.0.0.1:{port}',session_key=secrets.token_urlsafe(48),
              monitor_token=secrets.token_urlsafe(32),local_token=secrets.token_urlsafe(32))
conf.update(worker_sha256=pin,port=conf.get('port',port))
if settings.exists():json.loads(settings.read_text())
else:
    defaults=dict(mode='observe',policy={'sod':[['approve-payment','release-payment']]},
                  sources={},routes={},principals={name:dict(token=secrets.token_urlsafe(40),role=role)
                    for name,role in [('operator','admin'),('reader','reader'),('policy','policy')]})
    with settings.open('x') as f:json.dump(defaults,f,indent=2)
tmp=state/('config.'+secrets.token_hex(12))
with tmp.open('x') as f:json.dump(conf,f,indent=2)
tmp.replace(cfg)

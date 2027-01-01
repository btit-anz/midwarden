# SPDX-License-Identifier: Apache-2.0
"""Persistent single-node registry. All execution decisions go through Rattle."""
import hashlib, secrets, time, sys, json, subprocess, datetime, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'evidence-v4'))
sys.path.insert(1,str(ROOT/'product'))
from contract import canonical, digest, require, loads, ident, native, validate, TYPES, CONTEXT
from rules import Evidence, truth
import protocols

SCHEMA="""
CREATE TABLE IF NOT EXISTS rejected(source TEXT,id TEXT,hash TEXT,PRIMARY KEY(source,id));
CREATE TABLE IF NOT EXISTS binding(source TEXT PRIMARY KEY, stamp INTEGER, accepted TEXT);
CREATE TABLE IF NOT EXISTS snapshots(source TEXT PRIMARY KEY, asof INTEGER, received INTEGER, body TEXT, fingerprint TEXT);
CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, owner TEXT NOT NULL, creator TEXT, state INTEGER,
 version INTEGER, spec TEXT, registered INTEGER, due INTEGER, expires INTEGER, keyhash TEXT, reviewer TEXT);
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, grant_id TEXT, run TEXT, ref TEXT, phase TEXT, stamp INTEGER, outcome TEXT);
CREATE TABLE IF NOT EXISTS signals(issuer TEXT, jti TEXT, session TEXT, stamp INTEGER, PRIMARY KEY(issuer,jti));
CREATE TABLE IF NOT EXISTS envelopes(source TEXT, id TEXT, event_time INTEGER, receipt INTEGER, hash TEXT, PRIMARY KEY(source,id));
CREATE TABLE IF NOT EXISTS history(seq INTEGER PRIMARY KEY, time INTEGER, actor TEXT, action TEXT, ref TEXT, data TEXT, prev TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS signoffs(task TEXT PRIMARY KEY, reviewer TEXT, until INTEGER, version INTEGER);
CREATE TABLE IF NOT EXISTS tickets(id TEXT PRIMARY KEY, state TEXT, assignee TEXT, version INTEGER, reference TEXT);
CREATE INDEX IF NOT EXISTS by_session ON signals(session);
CREATE INDEX IF NOT EXISTS by_grant ON tasks(grant_id);
"""
STATES=['','nominated','review','active','revoking','revoked','retired']
OPS=['','accept','certify','revoke','rotate','confirm','review','retire']
FIELDS='asset subject tool resource action route purpose revision recipient session'.split()
POLICY=dict(team='operations',window=300,dormant=7776000,rotate=604800,sod=[],egress={},sensitive=['write','export'])
def clock():return int(time.time())

def journal(c,actor,op,ref,data):
    row=c.execute('SELECT hash FROM history ORDER BY seq DESC LIMIT 1').fetchone()
    prev=row[0] if row else '0'*64
    record=[clock(),actor,op,ref,canonical(data),prev]
    h=digest(record)
    c.execute('INSERT INTO history(time,actor,action,ref,data,prev,hash) VALUES(?,?,?,?,?,?,?)',record+[h])
    return h

def verify(c):
    prev='0'*64
    n=0
    for row in c.execute('SELECT * FROM history ORDER BY seq'):
        n+=1
        require(row['seq']==n and row['prev']==prev and row['hash']==digest(list(row)[1:-1]),'journal mismatch')
        prev=row['hash']
    return dict(valid=True,count=n,head=prev)

def fetch(c,key):
    row=c.execute('SELECT * FROM grants WHERE id=?',(ident(key),)).fetchone()
    require(row is not None,'grant unknown')
    grant=dict(row)
    grant['spec']=loads(grant['spec'])
    return grant

def clean(grant):
    return {**{k:v for k,v in grant.items() if k!='keyhash'},'status':STATES[grant['state']]}

def all_grants(c):
    return [clean(fetch(c,row[0])) for row in c.execute('SELECT id FROM grants ORDER BY registered DESC,id')]

def inventory():
    # A read-only view of processes using this account. No arguments or environments.
    import os
    rows={}
    now=clock()
    for p in Path('/proc').glob('[0-9]*'):
        try:
            if p.stat().st_uid!=os.geteuid():continue
            exe=(p/'exe').resolve(strict=True)
            key='proc-'+digest(str(exe))[:20]
            rows[key]=dict(kind='asset',id=key,type='service',mode='integrated',state='active',
                           title=re.sub('[^a-zA-Z0-9_-]','-',exe.name)[:70] or key,at=now)
        except (OSError,RuntimeError):continue
    return list(rows.values())

def snapshot(c,source,rows,at,actor,observed=None,*,blocked_through=None):
    now=clock()
    require(type(rows) is list and 0<=len(rows)<=25000 and type(at) is int and 0<at<=now+5)
    observed=now if observed is None else observed
    require(type(observed) is int and at<=observed<=now+5)
    seen=set()
    for f in rows:
        validate(f,at,TYPES)
        if blocked_through is not None:require(f["at"]<=f.get("observed",f["at"])<=at)
        require((f['kind'],f['id']) not in seen)
        seen.add((f['kind'],f['id']))
    previous=c.execute('SELECT asof,fingerprint FROM snapshots WHERE source=?',(source,)).fetchone()
    h=digest(rows)
    if previous and at<=previous[0]:
        if at==previous[0]:require(previous[1]==h,'conflicting snapshot')
        return False
    if blocked_through is not None and at<=blocked_through:return False
    c.execute('INSERT OR REPLACE INTO snapshots VALUES(?,?,?,?,?)',(source,at,now,canonical(rows),h))
    journal(c,actor,'snapshot',source,dict(at=at,observed=observed,received=now,count=len(rows),digest=h))
    return True

def population_digest(profile,rows):
    members=sorted((x['kind'],x['id']) for x in rows)
    require(len(set(members))==len(members),'duplicate facts')
    return digest([profile['source'],profile['scope'],profile['scope_version'],members])

def check_scope(profile,data):
    if 'scope_version' in profile or 'population_digest' in profile:
        version=profile.get('scope_version')
        require(type(version) is str and version.strip() and data.get('scope_version')==version)
        require(profile.get('population_digest')==population_digest(profile,data['facts']),'coverage drift')

def event(c,actor,profile,d):
    require(d['specversion']=='1.0' and d['type']=='ai.midwarden.inventory.v1'
            and d['source']==profile['source'] and d['datacontenttype']=='application/json')
    ref=ident(d['id'])
    now=clock()
    stamp=datetime.datetime.fromisoformat(d['time'].replace('Z','+00:00'))
    require(stamp.tzinfo is not None)
    at=int(stamp.timestamp())
    require(0<at<=now+5)
    old=c.execute('SELECT hash FROM envelopes WHERE source=? AND id=?',(actor,ref)).fetchone()
    h=digest(d)
    if old:
        require(old[0]==h,'event collision')
        return dict(duplicate=True)
    rejected=c.execute('SELECT hash FROM rejected WHERE source=? AND id=?',(actor,ref)).fetchone()
    if rejected:
        require(rejected[0]==h,'event collision')
        return dict(drift=True,duplicate=True)
    data=d['data']
    scoped='scope_version' in profile
    if scoped:
        prior=c.execute('SELECT stamp FROM binding WHERE source=?',(actor,)).fetchone()
        try:
            require(type(data) is dict and type(data.get('facts')) is list and len(data['facts'])<=25000)
            require(data.get('complete') is True and data.get('scope')==profile['scope'])
            check_scope(profile,data)
        except (KeyError,ValueError,TypeError):
            c.execute('INSERT INTO rejected VALUES(?,?,?)',(actor,ref,h))
            if not prior or at>=prior[0]:
                c.execute('INSERT OR REPLACE INTO binding VALUES(?,?,NULL)',(actor,at))
            journal(c,actor,'scope_drift',ref,dict(reason='scope validation failed'))
            return dict(drift=True)

    require(data['complete'] is True and data['scope']==profile['scope'])
    require(all(x['kind'] in profile['kinds'] for x in data['facts']))
    if scoped:require(type(data.get('observed')) is int)
    updated=snapshot(c,actor,data['facts'],at,actor,data['observed'],
                     blocked_through=(prior[0] if prior else 0) if scoped else None)
    if updated:
        c.execute('DELETE FROM binding WHERE source=?',(actor,))
        if scoped:
            c.execute('INSERT INTO binding VALUES(?,?,?)',(actor,at,profile['population_digest']))
    c.execute('INSERT INTO envelopes VALUES(?,?,?,?,?)',(actor,ref,at,now,h))
    journal(c,actor,'event',ref,dict(at=at,hash=h,updated=updated))
    return dict(updated=updated,duplicate=False)

def _trusted_minimum_by_kind(profile):
    """Local sources.<source>.minimumByKind, e.g. {"asset": 5}.
    A lower bound detects some scope loss, never proves completeness.
    """
    require(type(profile) is dict and set(profile)<=set(
        'source scope kinds ttl partial gate stages limitNote minimumByKind scope_version population_digest'.split()))
    if 'scope_version' in profile or 'population_digest' in profile:
        require(profile.get('gate') is True)
        for key in ('source','scope','scope_version'):
            value=profile.get(key)
            require(type(value) is str and value.strip() and len(value)<=128)
        value=profile.get('population_digest')
        require(type(value) is str and re.fullmatch('[0-9a-f]{64}',value))
    for flag in ('gate','partial'):
        if flag in profile:require(type(profile[flag]) is bool)
    for name in ('scope','limitNote'):
        if name in profile:require(type(profile[name]) is str)
    stages=profile.get('stages',[])
    require(type(stages) is list and all(type(v) is str for v in stages))
    require(type(profile.get('kinds')) is list and all(type(v) is str for v in profile['kinds']))
    floors=profile.get('minimumByKind',{})
    require(type(floors) is dict)
    for kind,n in floors.items():
        require(type(kind) is str and kind in TYPES and kind in profile['kinds'])
        require(type(n) is int and 0<=n<=25000)
    require(sum(floors.values())<=25000)
    if any(floors.values()):require(profile.get('gate') is True)
    return floors

def validate_floor_locations(settings):
    def visit(obj,path):
        if isinstance(obj,list):
            for value in obj:visit(value,path+('*',))
        if not isinstance(obj,dict):return
        for key,value in obj.items():
            if key.casefold().startswith('minimumbykind'):
                require(key=='minimumByKind' and len(path)==2 and path[0]=='sources')
            visit(value,path+(key,))
    visit(settings,())

def facts(c,settings,evaluate):
    now=clock()
    items=[]
    coverage=[]
    validate_floor_locations(settings)
    profiles={'host':dict(ttl=600,kinds=['asset'],partial=True),**settings.get('sources',{})}
    if 'scim' in settings:profiles['scim']=dict(ttl=settings['scim'].get('ttl',900),kinds=['person','link'],partial=True)
    for name,p in profiles.items():
        floors=_trusted_minimum_by_kind(p)
        row=c.execute('SELECT rowid,* FROM snapshots WHERE source=?',(name,)).fetchone()
        rows=loads(row['body']) if row else []
        if row:require(row['fingerprint']==digest(rows))
        status='unconnected' if not row else 'current' if now-row['asof']<=p['ttl'] else 'stale'
        counts={kind:0 for kind in p['kinds']}
        for f in rows:
            require(f['kind'] in p['kinds'])
            counts[f['kind']]+=1
        shortfall=any(counts[kind]<n for kind,n in floors.items())
        drift=False
        if 'scope_version' in p:
            bound=c.execute('SELECT stamp,accepted FROM binding WHERE source=?',(name,)).fetchone()
            drift=not (row and bound and bound[0]==row['asof'] and bound[1]==p['population_digest']==population_digest(p,rows))
            shortfall=shortfall or drift
        partial=p.get('partial',True) is not False or shortfall
        limit_note=p.get('limitNote','This source covers only the configured population.')
        if shortfall:
            limit_note='This source is incomplete for configured population floors.'
        if drift:limit_note="Scope drift or missing approved snapshot."
        coverage.append(dict(id=name,kinds=p['kinds'],stages=p.get('stages',[]),at=row['asof'] if row else 0,
            received=row['received'] if row else 0,status=status,partial=partial,shortfall=shortfall,count=len(rows),
            records=len(rows),gate=p.get('gate',False),limitNote=limit_note,conflict=False,scope=p.get('scope',name)))
        for f in rows:
            items.append(dict(f,_source=name,_seq=row['rowid'],_stale=status!='current'))
    return Evidence(items,coverage,now,{**POLICY,**settings.get('policy',{})},evaluate=evaluate)

def sync_scim(c,settings,evaluate,actor):
    conf=settings['scim']
    result=protocols.scim(conf,evaluate)
    now=clock()
    rows=[]
    for user,active in result.pop('accounts').items():
        rows.append(dict(kind='person',id=ident(user),state={1:'active',2:'disabled',0:'unknown'}[active],at=now))
    for member in result['directMemberships']:
        rows.append(dict(kind='link',id='membership-'+digest([member['member'],member['group']])[:28],at=now,
            src=ident(member['member']),dst=ident(member['group']),rel='member',
            state='active' if member['verdict']=='supported' else 'unknown'))
    snapshot(c,'scim',rows,now,actor)
    summary=dict(users=result['users'],groups=result['groups'],missing=len(result['missingMemberLists']),
                 disabledMembers=sum(x['verdict']=='exception' for x in result['directMemberships']))
    journal(c,actor,'directory-review','scim',summary)
    return summary

def binding(evaluate,expected,actual):
    codes={}
    def code(x):return codes.setdefault(x,len(codes)+1) if x else 0
    values=[]
    for field in FIELDS+['schema','args']:
        values.extend([code(expected.get(field)),code(actual.get(field))])
    result=evaluate([(12,values[i:i+12]) for i in range(0,len(values),12)])
    return truth(all(x=='supported' for x in result))

def check_conflict(c,grant,settings,evaluate):
    active=set()
    spec=grant['spec']
    for r in c.execute('SELECT spec FROM grants WHERE state=3 AND id!=?',(grant['id'],)):
        other=loads(r[0])
        if other['asset']==spec['asset'] or other['subject']==spec['subject']:
            active.add(other['action'])
    checks=[]
    for a,b in settings.get('policy',{}).get('sod',[]):
        checks.append((9,[truth(a in active),truth(b in active),truth(a==spec['action']),truth(b==spec['action'])]))
    return any(v!='supported' for v in evaluate(checks))

def register(c,actor,data,settings):
    key=ident(data['id'])
    owner=ident(data['owner'])
    spec={k:ident(data[k]) for k in FIELDS}
    route=settings['routes'][spec['route']]
    require(spec['tool'] in route['tools'] and spec['action'] in route['actions'])
    require(route['tools'][spec['tool']]==data['schema'] and re.fullmatch('[a-f0-9]{64}',data['schema']))
    require(type(data['arguments']) is dict)
    spec.update(schema=data['schema'],args=digest(data['arguments']),routeVersion=digest(route))
    now=clock()
    end=data['until']
    require(type(end) is int and now<end<=now+31536000)
    spec['until']=end
    c.execute('INSERT INTO grants VALUES(?,?,?,?,?,?,?,?,?,?,?)',
              (key,owner,actor,1,1,canonical(spec),now,0,0,None,None))
    journal(c,actor,'nominate',key,dict(owner=owner,scope=digest(spec)))
    return clean(fetch(c,key))

def taskid(key,run,ref):
    return digest([ident(key),ident(run),ident(ref)])

def change(c,actor,role,b,settings,evaluate):
    op=b['op']
    if op=='nominate':
        require(role=='admin')
        return register(c,actor,b,settings)
    g=fetch(c,b['id'])
    require(type(b['version']) is int and g['version']==b['version'],'stale version')
    now=clock()
    spec=g['spec']
    if op=='approve-task':
        require(g['state']==3 and role=='reviewer' and actor not in (g['owner'],g['creator'],spec['subject'],spec['asset']))
        ref=taskid(g['id'],b['run'],b['request'])
        require(not c.execute('SELECT 1 FROM tasks WHERE id=?',(ref,)).fetchone())
        c.execute('INSERT OR REPLACE INTO signoffs VALUES(?,?,?,?)',(ref,actor,min(g['due'],now+300),g['version']))
        journal(c,actor,op,g['id'],dict(task=ref,scope=digest(spec)))
        return dict(approved=ref)
    require(op in OPS[1:])
    independent=actor not in (g['creator'],g['owner'],spec['subject'],spec['asset'])
    elevated=role==('reviewer' if op=='certify' else 'admin')
    if op=='accept':require(role in ('owner','admin'))
    ok=True
    if op=='certify':
        ok=now<spec['until'] and not check_conflict(c,g,settings,evaluate)
    if op=='confirm':
        ok=not g['keyhash'] and not c.execute("SELECT 1 FROM tasks WHERE grant_id=? AND phase IN ('reserved','uncertain')",(g['id'],)).fetchone()
    decision=evaluate([(10,[OPS.index(op),g['state'],truth(actor==g['owner']),truth(independent),truth(elevated),truth(ok)])])[0]
    require(decision=='supported','transition refused')
    if op=='confirm':
        route=settings['routes'][spec['route']]
        require(digest(route)==spec['routeVersion'])
        if 'disableAccount' in route:
            require(settings.get('mode')=='enforce' and route.get('enabled') is True)
            # Never disable an account while another live grant needs it.
            others=c.execute("SELECT spec FROM grants WHERE state=3 AND id!=?",(g['id'],))
            require(not any(loads(item[0])['asset']==spec['asset'] for item in others))
            require(route['disableAccount']==spec['asset'])
            result=protocols.disable(settings['scim'],spec['asset'])
            journal(c,actor,'directory-readback',g['id'],result)
    state={'accept':2,'certify':3,'review':2,'revoke':4,'confirm':5,'retire':6,'rotate':3}[op]
    if op=='certify':
        g['reviewer']=actor
        g['due']=min(now+settings.get('reviewSeconds',7776000),spec['until'])
    credential=None
    if op=='rotate':
        require(now<g['due'])
        credential=secrets.token_urlsafe(40)
        g['keyhash']=digest(credential)
        g['expires']=min(g['due'],now+settings.get('keySeconds',3600))
    if state!=3:g.update(keyhash=None,expires=0)
    c.execute('UPDATE grants SET state=?,version=version+1,due=?,expires=?,keyhash=?,reviewer=? WHERE id=?',
        (state,g['due'],g['expires'],g['keyhash'],g['reviewer'],g['id']))
    journal(c,actor,op,g['id'],dict(state=STATES[state],scope=digest(spec),version=g['version']+1))
    result=clean(fetch(c,g['id']))
    if credential:result['credential']=credential
    return result

def receipt_counts(rows):
    """Summarise configured opaque evidence metadata, never case references or proof of enforcement."""
    from descriptive_module import describe_operation_target_evidence
    if type(rows) is not list or len(rows)>1000:
        return dict(unverified=0,unknown=0,invalid_batch=True)
    counts=dict(unverified=0,unknown=0,invalid_batch=False)
    for row in rows:
        status='unknown'
        if type(row) is dict:
            try:
                status=describe_operation_target_evidence(row.get('operation'),row.get('revision'),row.get('source'),row.get('route'),row.get('receipt'))['status']
            except ValueError:
                pass
        counts[status]+=1
    return counts


def report(c,settings,evaluate):
    d=facts(c,settings,evaluate).report()
    d['targetEvidence']=receipt_counts(settings.get('targetEvidence',[]))
    d['grants']=all_grants(c)
    d['jobs']=[dict(x) for x in c.execute('SELECT * FROM tasks ORDER BY rowid DESC LIMIT 100')]
    d['history']=[dict(x) for x in c.execute('SELECT * FROM history ORDER BY seq DESC LIMIT 100')]
    d['ssoRevocations']=c.execute('SELECT COUNT(*) FROM signals').fetchone()[0]
    pending=[dict(x) for x in c.execute("SELECT * FROM tasks WHERE phase IN ('reserved','uncertain')")]
    for job in pending:
        d['issues'].append(dict(id=job['id'],asset=job['grant_id'],at=job['stamp'],
            severity='high',rule='unconfirmed-call',reason='Check the target before retrying.'))
    for grant in d['grants']:
        if grant['state']>=5:continue
        reason=''
        if grant['state']==1:reason='Waiting for the nominated owner to accept.'
        if grant['state']==2:reason='An independent reviewer must certify this access.'
        if grant['state']==4:reason='The gateway is closed. Check the target and outstanding tasks.'
        if grant['state']==3:
            expiry,review=evaluate([(8,[1,grant['registered'],grant['expires'],clock()]),(5,[1,grant['due'],clock()])])
            if expiry!='supported':reason='No valid gateway credential. Rotate or revoke.'
            if review!='supported':reason='Review expired. Open a new review before restoring access.'
        if reason:
            d['issues'].append(dict(id='grant-'+grant['id'],asset=grant['spec']['asset'],at=grant['registered'],
                severity='medium',rule='grant-'+grant['status'],reason=reason))
    assignment={r['id']:dict(r) for r in c.execute('SELECT * FROM tickets')}
    for i in d['issues']:i['case']=assignment.get(i['id'],dict(state='open',assignee='',version=0,reference=''))
    d['totals'].update(source_shortfalls=sum(x['shortfall'] for x in d['coverage']),issues=len(d['issues']),grants=len(d['grants']),unassigned=sum(not i['case']['assignee'] for i in d['issues']))
    return d

def task_context(g,b):
    s=g['spec']
    return dict(subject=dict(type='identity',id=s['subject']),action=dict(name=s['action']),
        resource=dict(type='resource',id=s['resource']),context={**s,'grant':g['id'],'request':b['request'],'run':b['run']})

def decision(c,b,settings,evaluate,remote=True,reserved=False):
    # Refresh state immediately before dispatch and again before returning data.
    grant=fetch(c,b['grant'])
    key=taskid(grant['id'],b['run'],b['request'])
    require(type(b['arguments']) is dict)
    spec=grant['spec']
    route=settings['routes'][spec['route']]
    actual={k:ident(b[k]) for k in FIELDS}
    actual.update(args=digest(b['arguments']),schema=b['schema'])
    require(type(b['schema']) is str)
    bound=binding(evaluate,spec,actual)
    now=clock()
    signoff=c.execute('SELECT 1 FROM signoffs WHERE task=? AND until>? AND version=?',(key,now,grant['version'])).fetchone()
    prior=c.execute('SELECT phase FROM tasks WHERE id=?',(key,)).fetchone()
    revoked=c.execute('SELECT 1 FROM signals WHERE session=?',(spec['session'],)).fetchone()
    approved=truth(bool(signoff))
    conflict=check_conflict(c,grant,settings,evaluate)
    risk=evaluate([(11,[truth(spec['action'] not in settings.get('lowRisk',['read'])),
                truth(spec['recipient']!='none'),truth(conflict),truth(spec['asset']!=spec['subject']),
                truth(spec['routeVersion']!=digest(route))])])[0]
    evidence=facts(c,settings,evaluate)
    current=all(x['status']=='current' and not x['partial'] for x in evidence.coverage if x['gate'])
    known=not evidence.dupes
    if route.get('requireAsset',True):
        a=evidence.get('asset',spec['asset'])
        known=known and a is not None and a['state']=='active' and any(
            x['id']==a['_source'] and x['gate'] and not x['partial'] and x['status']=='current' for x in evidence.coverage)
    account=member=True
    if 'group' in route:
        known=known and any(x['id']=='scim' and x['status']=='current' for x in evidence.coverage)
        who=evidence.get('person',spec['subject'])
        account=bool(who and who['_source']=='scim' and who['state']=='active')
        member=any(e['_source']=='scim' and e['state']=='active' and e['rel']=='member' and e['dst']==route['group']
                   for e in evidence.edges[spec['subject']])
    trust=evaluate([(15,[truth(known),truth(account),truth(member),truth(remote),
                        truth(bool(grant['reviewer'])),truth(current)])])[0]
    inputs=[grant['state'],now,grant['registered'],spec['until'],grant['due'],grant['expires'],
            truth(bool(grant['owner'])),approved,bound,{'supported':1,'exception':2,'pending':3}.get(risk,0),
            truth(trust=='supported'),truth(bool(prior) and not (reserved and prior['phase']=='reserved')),
            truth(spec['routeVersion']==digest(route)),truth(bool(revoked))]
    verdict=evaluate([(13,inputs)])[0]
    return dict(id=key,verdict=verdict,decision=verdict=='supported',risk=risk,
                scope=bound==1,current=trust=='supported',revoked=bool(revoked),version=grant['version'])

def invoke(connection,settings,evaluate,b,token):
    # Persist the reservation before any possible side effect. Never auto-replay
    # a timed-out or interrupted call. Secrets and tool inputs stay out of storage.
    with connection() as c:
        c.execute('BEGIN IMMEDIATE')
        g=fetch(c,b['grant'])
        require(g['keyhash'] and secrets.compare_digest(g['keyhash'],digest(token)))
        spec=g['spec']
        result=decision(c,b,settings,evaluate)
        key=result['id']
        journal(c,spec['asset'],'evaluate',g['id'],result)
        if not result['decision']:return result,403
        route=settings['routes'][spec['route']]
        if settings.get('mode')!='enforce' or route.get('enabled') is not True:
            return dict(**result,executed=False,mode='observe'),200
        delegated=spec['asset']!=spec['subject']
        require(not delegated or route.get('exchange',{}).get('actor')==spec['asset'])
        c.execute('INSERT INTO tasks VALUES(?,?,?,?,?,?,?)',(key,g['id'],b['run'],b['request'],'reserved',clock(),None))
    phase='preflight'
    try:
        remote=True
        if 'policy' in route:remote=protocols.policy(route['policy'],task_context(g,b),key)
        bearer=None
        if remote and 'exchange' in route:
            bearer,metadata=protocols.exchange(route['exchange'],b['subjectToken'],spec['subject'],b.get('actorToken'))
            with connection() as c:journal(c,spec['asset'],'token-exchange',key,metadata)
        if remote:
            tools,send=protocols.rpc(route['mcp'],bearer)
            remote=tools.get(spec['tool'])==spec['schema']
        with connection() as c:
            c.execute('BEGIN IMMEDIATE')
            current=decision(c,b,settings,evaluate,remote,True)
            if not current['decision'] or current['version']!=g['version']:
                c.execute("UPDATE tasks SET phase='denied' WHERE id=?",(key,))
                journal(c,spec['asset'],'blocked',key,current)
                return dict(decision=False,id=key),403
            journal(c,spec['asset'],'dispatch',key,dict(schema=spec['schema'],tool=spec['tool']))
        phase='dispatch'
        reply=send('tools/call',dict(name=spec['tool'],arguments=b['arguments']))
        require(type(reply.get('content')) is list)
        with connection() as c:
            c.execute('BEGIN IMMEDIATE')
            current=decision(c,b,settings,evaluate,True,True)
            release=current['decision'] and current['version']==g['version'] and reply.get('isError',False) is False
            state='released' if release else 'withheld'
            if reply.get('isError',False) is not False:state='uncertain'
            c.execute('UPDATE tasks SET phase=?,outcome=? WHERE id=?',(state,digest(reply),key))
            journal(c,spec['asset'],state,key,dict(resultHash=digest(reply),decision=current['decision']))
        if not release:return dict(id=key,decision=False),403
        return dict(id=key,decision=True,result=reply),200
    except Exception:
        with connection() as c:
            status='uncertain' if phase=='dispatch' else 'blocked'
            c.execute('UPDATE tasks SET phase=? WHERE id=?',(status,key))
            journal(c,spec['asset'],status,key,dict(stage=phase))
        return dict(id=key,decision=False,status=status),503

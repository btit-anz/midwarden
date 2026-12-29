# SPDX-License-Identifier: Apache-2.0
"""Derive bounded review and task evidence. No external calls or writes."""
from collections import defaultdict,Counter
from contract import CONTEXT,EVENTS,require,ident,native,digest,decision_inputs
def truth(x):
    return 0 if x is None else 1 if x else 2
def relevant(x,at):
    return x.get('state','active') in ('active','approved','accepted') and x.get('start',0)<=at<x.get('until',4102444799)
def same(a,b,keys):return all(k in a and a[k]==b.get(k) for k in keys.split())
def mark(f):return [f['_source'],f['kind'],f['id'],f.get('_seq',0)]
class Evidence:
    def __init__(self,facts,coverage,now,policy,evaluate=native):
        self.now=now
        self.coverage=coverage
        self.cfg=policy
        self.evaluate=evaluate
        self.by=defaultdict(dict); self.seen=set(); self.dupes=set()
        self.edges=defaultdict(list); self.rev=defaultdict(list);self.issues=[];self.scores=[]
        self.activities=defaultdict(list);self.observations=defaultdict(list)
        self.changes=defaultdict(list)
        self.due=defaultdict(list)
        self.usages=defaultdict(list)
        self.gaps=set()
        for f in facts:
            k,id_=f['kind'],f['id']
            if id_ in self.by[k]:
                self.dupes.add((k,id_))
            else:self.by[k][id_]=f
        self.assets=self.by['asset']
        for k,id_ in sorted(self.dupes):
            f=self.by[k].pop(id_)
            self.issue('conflicting-source',id_,'critical',f,'Reconcile competing assertions for '+k+'.')
        for link in self.by['link'].values():
            if self.fresh(link) and relevant(link,now):
                self.edges[link['src']].append(link)
                self.rev[link['dst']].append(link)
        for k,a in self.assets.items():
            for rel,field in [('owns','owner'),('backup','backup'),('sponsor','sponsor')]:
                accepted={x['src'] for x in self.rev[k] if x['rel']==rel and x.get('state')=='accepted'
                    and x['_source'] in self.cfg.get('ownershipSources',[])}
                if not accepted:continue
                if len(accepted)>1 or (a.get(field) and a[field] not in accepted):
                    self.issue('conflicting-'+field,k,'high',a,'Resolve conflicting assignments at source.',self.cfg['team'])
                    a.pop(field,None)
                else:a[field]=next(iter(accepted))
        for f in self.by['activity'].values():self.activities[f['asset']].append(f)
        for f in self.by['operation'].values():
            self.activities[f['asset']].append(f);self.usages[f['request']].append(f)
        for f in self.by['observation'].values():
            self.observations[f['asset']].append(f)
        for f in self.by['review'].values():self.due[f['asset']].append(f)
        for f in self.by['change'].values():self.changes[f.get('request',f['id'])].append(f)
    def fresh(self,f):
        return f and not f.get('_stale') and f['at']<=self.now
    def get(self,kind,key):
        f=self.by[kind].get(key)
        return f if self.fresh(f) else None
    def issue(self,rule,asset,severity,f,description,owner=None,detail=None):
        a=self.assets.get(asset,{})
        code=digest([rule,asset,f.get('kind'),f.get('id'),f.get('_source')])[:24]
        self.issues.append(dict(id=code,rule=rule,asset=asset,severity=severity,at=f.get('at',self.now),
            owner=owner or a.get('owner') or self.cfg['team'],reason=description,
            evidence=mark(f) if '_source' in f else [],detail=detail or {}))
    def traverse(self,start,reverse=False,exclude=None,add=None):
        edges=[e for group in self.edges.values() for e in group if e['id']!=exclude]
        if add:edges.append(add)
        result=self.evaluate([(31,(start,edges,reverse))])
        if type(result) is tuple and len(result)==2:
            return result
        if type(result) is list and len(result)==1:
            item=result[0]
            if type(item) is tuple and len(item)==2:
                return item
            return item,False
        return result,False
    def separation(self,rights,pending=()):
        pairs=self.cfg['sod']
        frames=[(9,[truth(a in rights),truth(b in rights),truth(a in pending),truth(b in pending)])
                for a,b in pairs]
        return zip(pairs,self.evaluate(frames),strict=True)
    def impact(self,src,mode='current',link=None):
        ident(src); require(mode in ('current','remove','add'))
        if mode=='remove':
            link=self.get('link',ident(link));require(link and link['src']==src)
        if mode=='add':
            require(set(link)=={'rel','dst'} and link['rel'] in ('invoke','delegate','runs_as','access','grants','member','depends'))
            link=dict(id='proposed',src=src,dst=ident(link['dst']),rel=link['rel'])
        before,partial=self.traverse(src)
        after,p2=self.traverse(src,exclude=link['id'] if mode=='remove' else None,add=link if mode=='add' else None)
        users,pu=self.traverse(src,True)
        consumers,pc=self.traverse(link['dst'] if link else src,True)
        direct={x['dst'] for x in self.edges[src] if x['rel'] in ('access','grants')}
        def conflicts(vals):return [p for p,v in self.separation(vals) if v=='exception']
        return dict(id=src,mode=mode,paths=after,consumers=sorted(set(consumers)-{src}),
                    callers=sorted(set(users)-{src}),controllers=[x['src'] for x in self.rev[src] if x['rel']=='configure'],
                    added=sorted(after.keys()-before.keys()),lost=sorted(before.keys()-after.keys()),
                    indirect=sorted(x for x in after if x not in direct and x!=src and len(after[x])>1),
                    conflicts=conflicts(after),priorConflicts=conflicts(before),truncated=partial or p2 or pu or pc,
                    coverage='known links only',changesApplied=False)
    def authorize(self,r,at=None):
        # A call is bound to one task. A human sponsor never substitutes for a delegation.
        at=self.now if at is None else at
        facts=[]; checks={};ids=CONTEXT.split()
        require(set(ids+['request','grant','route'])<=r.keys())
        require(r.keys()<=set(ids+['request','grant','route','login','approval','channel','credential']))
        for val in r.values():ident(val)
        def get(k,id_):
            f=self.get(k,id_)
            if f and f['at']<=at:facts.append(mark(f));return f
        def check(k,x):checks[k]=truth(x)
        a=get('asset',r['asset']);g=get('grant',r['grant'])
        check('activeWorkload',a and relevant(a,at))
        check('configuration',a and a.get('build') and r['build']==a['build'])
        check('currentGrant',g and relevant(g,at))
        check('scope',g and same(r,g,CONTEXT))
        check('route',g and g.get('scope') and r['route']==g.get('scope'))
        cap=r['capacity'];require(cap in ('autonomous','delegated','partner'))
        if cap in ('partner','delegated') or r['engagement']!='none':
            e=get('engagement',r['engagement'])
            check('engagement',e and relevant(e,at) and same(e,r,'org subject purpose'))
            person=e and get('person',e['sponsor'])
            check('eligibleSponsor',person and relevant(person,at))
        else:
            check('jobPrincipal',r['subject']==r['asset'])
        if cap!='autonomous' or (g and g.get('mfa')=='required'):
            session=get('login',r.get('login'))
            check('login',session and relevant(session,at) and session['subject']==r['subject'])
            check('assurance',session and g and 0<=at-session['at']<g.get('maxAge',300) and
                  session.get('strength',0)>=(2 if g.get('mfa','required')=='required' else 1))
        sensitive=r['action'] in self.cfg.get('sensitive',[]) or r['recipient']!='none'
        if sensitive or not g or g.get('approval','required')=='required':
            approve=get('approval',r.get('approval'))
            check('boundConsent',approve and approve['state']=='approved' and relevant(approve,at)
                  and same(r,approve,CONTEXT+' request') and approve['actor'] not in (r['asset'],r['subject'])
                  and g and approve['at']>=g['at'])
        if r['recipient']!='none':
            check('egress',g and 'channel' in r and r['channel']==g.get('channel') and
                  r['channel'] in self.cfg.get('egress',{}).get(r['class'],[]))
        if g and g.get('credential'):
            check('credentialBinding',g['credential']==r.get('credential'))
        if r.get('credential'):
            c=get('credential',r['credential'])
            check('credential',c and relevant(c,at) and c['asset']==r['asset'] and c.get('purpose')==r['purpose'] and 'until' in c)
        for cut in self.by['cutoff'].values():
            if cut['state'] in ('approved','final') and cut['effective']<=at and cut['grant']==r['grant'] and cut['asset']==r['asset']:
                check('withdrawn',False);facts.append(mark(cut))
        check('trustedInputs',bool(self.coverage) and not self.dupes and not any(c['conflict'] or (c.get('gate') and (c.get('partial') or c['status']!='current')) for c in self.coverage))
        # Rattle evaluates grant lifetime, delegation and the task binding.
        ids_map={}
        def code(s):
            return 0 if not s else ids_map.setdefault(s,len(ids_map)+1)
        mode=cap in ('partner','delegated') or r['engagement']!='none'
        required=sensitive or not g or g.get('approval','required')=='required'
        parts=[(8,[truth(g and g['state']=='active'),(g or {}).get('start',0),(g or {}).get('until',0),at])]
        for pos in range(0,len(ids),6):
            compare=[]
            for k in ids[pos:pos+6]:compare.extend([code(r[k]),code((g or {}).get(k))])
            parts.append((12,compare+[1]*(12-len(compare))))
        parts.append((14,[code(r['subject']),code(r['asset']),checks.get('eligibleSponsor',0),
                         checks.get('engagement',0) if mode else 2,checks.get('login',0),checks['scope'],
                         checks.get('egress',1),truth(required),checks.get('boundConsent',0),checks.get('credential',1)]))
        for i,v in enumerate(self.evaluate(parts)):
            checks['native'+str(i)]={'supported':1,'exception':2,'inconclusive':0}.get(v,3)
        chunks=list(checks.values())
        result=self.evaluate([(1,chunks[n:n+14]) for n in range(0,len(chunks),14)])
        verdict=next((k for k in ('exception','conflict','inconclusive') if k in result),'supported')
        return dict(effect='permit' if verdict=='supported' else 'deny',verdict=verdict,checks=checks,
                    basis=facts,operation=digest(r),evaluated=at,policy=digest(self.cfg))
    def recovery(self,c):
        t=c['effective'];end=c['deadline'];events=self.observations[c['asset']];controls=self.observations[c['control']]
        def scope(x):return same(x,c,'action resource target') and x['at']<=self.now
        def match(x):return scope(x) and same(x,c,'route grant credential')
        def success(x):return x['outcome']=='success'
        def after(x):return x['at']>=t and self.fresh(x)
        scoped=[x for x in events if match(x)]
        related=[x for x in scoped if after(x)]
        controls=[x for x in controls if scope(x) and x['route']==c['route'] and x['stage']=='target' and success(x) and x['credential']!=c['credential'] and x['grant']!=c['grant'] and self.fresh(x)]
        last=max((x['at'] for x in scoped if x['stage']=='target' and success(x)),default=None)
        base=[x for x in scoped if x['stage']=='target' and success(x) and 0<t-x['at']<=self.cfg['window'] and self.fresh(x)]
        denials=[x for x in related if x['stage']=='target' and x['outcome']=='denied' and x.get('reason')=='withdrawn' and x['at']<c['until']]
        first=min([x['at'] for x in denials],default=None)
        alts=[x for x in events if scope(x) and x['at']>=t and x['stage']=='target' and success(x) and not match(x)]
        late=[x for x in scoped if x['stage'] in ('target','issuance') and end<x['at']<=self.now and success(x)]
        gated=[x for x in scoped if x['stage']=='gateway' and x['outcome']=='denied' and x['at']>=t]
        issuer=[x for x in related if x['stage']=='issuer' and success(x) and x.get('cutoff')==c['id']]
        fresh=[x for x in related if x['stage']=='issuance' and x['outcome']=='denied' and x.get('reason')=='withdrawn']
        control=[x for x in controls if first and t<=x['at'] and abs(x['at']-first)<=self.cfg['window']]
        ok=[x for x in related if x['stage']=='integrity' and x.get('reason')=='unchanged' and success(x)]
        signals=[issuer,denials,fresh,base,control,ok]
        required=[x for x in self.coverage if 'observation' in x['kinds']]
        complete=bool(required and {'issuer','issuance','target','integrity'}<=set().union(*(set(x.get('stages',[])) for x in required))
                      and not any(x.get('partial') for x in required) and self.fresh(c) and all(x['status']=='current' for x in required) and
                      not self.dupes and all(x['at']>=end for x in required) and self.now>=end and first and first<=end
                      and any(x['at']<=first for x in issuer) and (last is None or last<first) and
                      any(0<t-x['at']<=self.cfg['window'] for x in controls) and
                      all(any(abs(x['at']-first)<=self.cfg['window'] for x in xs) for xs in (fresh,ok)))
        inputs={'decision':1 if c['state'] in ('approved','final') and t<=self.now else 2 if c['state'] in ('pending','requested') or t>self.now else 0}
        for label,items in zip(('issuerApplied','oldDenied','issuanceDenied','baseline','unaffected','integrity'),signals):
            inputs[label]=1 if items else 0
        inputs.update(coverage=1 if complete else 0,lateAccess=truth(bool(late)),alternate=truth(bool(alts)))
        self.scores.append((2,list(inputs.values())))
        return dict(id=c['id'],asset=c['asset'],effective=t,deadline=end,grant=c['grant'],route=c['route'],
                    lastSuccess=last,firstDenial=first,delaySeconds=first-t if first else None,
                    gatewayDenials=len(gated),otherRoutes=sorted(set(x['route'] for x in alts)),late=len(late),
                    checks=inputs,evidence=[mark(c)]+[mark(x) for x in (scoped+controls+alts)[-64:]])

    def report(self):
        now=self.now
        rows=[]; recoveries=[]
        for c in self.coverage:
            if c.get('partial') and c['status']=='current':
                self.issue('scope-limited',c['id'],'gap',{'at':c['at']},c['limitNote'])
            if c['status']!='current':
                self.issue('source-'+c['status'],c['id'],'high' if c['status']!='unconnected' else 'gap',{'at':c['at']},
                           'Reconcile the configured scope before relying on this feed.')
        for x in self.by['coverage'].values():
            if x['mode'] in ('unsupported','partial','manual') or x['state']!='complete':
                self.issue('connector-limit',x['id'],'gap',x,'Verify '+x['operation']+' separately. Connector mode is '+x['mode']+'.')
        for ref,events in self.activities.items():
            if ref not in self.assets:
                self.issue('unmatched-runtime',ref,'high',max(events,key=lambda a:a['at']),
                    'Correlate this runtime identifier with the register. Tool names alone do not establish identity.')
        for x in self.by['link'].values():
            if x['rel']=='runs_as' and x['dst'] not in self.assets and not x['dst'].startswith('unix-'):
                self.issue('unregistered-account',x['src'],'high',x,'Resolve the referenced account in the register.')
        for x in self.by['credential'].values():
            a=self.get('asset',x['asset'])
            if x['state']=='active':
                if not a or not relevant(a,now):
                    self.issue('credential-parent',x['asset'],'critical',x,'Active credential without confirmed active principal.')
                if not x.get('until') or x['until']<=now+self.cfg['rotate']:
                    self.issue('expiry',x['asset'],'high',x,'Check credential lifetime, replacement and dependent jobs.')
                if x.get('successor'):
                    y=self.get('credential',x['successor'])
                    if y and relevant(y,now):
                        self.issue('overlap',x['asset'],'high',x,'Replacement is active. Verify retirement of the old credential.')
                if x.get('parent'):
                    y=self.get('credential',x['parent'])
                    if not y or not relevant(y,now) or y['asset']!=x['asset']:
                        self.issue('residual-session',x['asset'],'critical',x,'Verify the child session separately from its parent.')
        for key,items in self.changes.items():
            for f in items:
                if f['state'] in ('pending','failed','requested','approved'):
                    self.issue('fulfilment-'+f['state'],f['asset'],'high' if f['state']=='failed' else 'medium',f,
                        'Check '+f['operation']+' and obtain independent read-back.')
                if f['state'] in ('closed','fulfilled','applied'):
                    a=self.get('asset',f['asset'])
                    matched=a and a['at']>=f['at'] and a['_source']!=f['_source'] and (
                        (f['operation']=='create' and a['state']=='active') or
                        (f['operation']=='disable' and a['state']=='disabled'))
                    if f['operation']=='credential':
                        matched=any(x['asset']==f['asset'] and x['at']>=f['at'] and x['type']==f.get('credentialType')
                            and x['_source']!=f['_source'] and self.fresh(x) and relevant(x,now) for x in self.by['credential'].values())
                    if not matched:self.issue('readback-needed',f['asset'],'medium',f,'Fulfilment reported. Check actual target state.')
        for x in self.by['privilege'].values():
            if x.get('group')=='absent' and any(x.get(k)=='present' for k in ('role','session','api')):
                self.issue('residual-admin',x['asset'],'critical',x,'Check local privileges, API credentials and open sessions independently.')
            if x.get('emergency')=='yes' and (not x.get('until') or x['until']<=now or x.get('reviewer') in (None,x['subject'])):
                self.issue('break-glass',x['asset'],'critical',x,'Require time bounds and an independent emergency access review.')
        for x in self.by['engagement'].values():
            if not relevant(x,now):
                for g in self.by['grant'].values():
                    if g['engagement']==x['id'] and relevant(g,now):
                        self.issue('expired-purpose',g['asset'],'high',g,'Reconcile this engagement only. Preserve independent mandates.')
        for r,events in self.usages.items():
            events.sort(key=lambda x:(x['at'],x['id']))
            for x in events:
                if x['outcome'] not in ('success','delivered','allowed'):continue
                payload={k:x[k] for k in (CONTEXT+' request grant route login approval channel credential').split() if k in x}
                result=self.authorize(payload,x['at'])
                if result['effect']!='permit':
                    self.issue('authority-'+result['verdict'],x['asset'],'critical' if result['verdict']=='exception' else 'high',
                        x,'Verify authority at '+x['stage']+' against the request, revision and recipient.',detail=result)
                if x['stage']=='read' and x['recipient']!='none' and not any(
                    same(x,y,CONTEXT+' grant route') and y['at']>=x['at'] and y['stage']=='delivery'
                    and y['outcome']=='delivered' and self.fresh(y) for y in events):
                    self.issue('delivery-unknown',x['asset'],'medium',x,'A read is recorded. Delivery remains unconfirmed.')
        for x in self.by['grant'].values():
            if x['state']=='active' and now>=x['until']:
                self.issue('expired-grant',x['asset'],'high',x,'Time limit reached. Verify access was actually withdrawn.')
        for x in self.by['review'].values():
            if x['state'] not in ('closed','complete','final') and x['due'] and now>=x['due']:
                self.issue('overdue-review',x['asset'],'high',x,'Obtain a decision for this '+x['category']+' review.',detail={'due':x['due']})
            if x.get('decision')=='revoke' and not any(c['asset']==x['asset'] and c['grant']==x.get('grant')
                and c['effective']>=x['at'] for c in self.by['cutoff'].values()):
                self.issue('revocation-pending',x['asset'],'high',x,'A review decision requires a scoped withdrawal record.')
        # Resolve records here. Rattle decides owner eligibility and review deadlines.
        obligations = []
        for a in self.assets.values():
            active_code = {'active': 1, 'disabled': 2, 'retired': 2}.get(a['state'], 0)
            owner = self.get('person', a.get('owner'))
            owner_code = 0
            expiry = 0
            if owner:
                owner_code = 1 if owner['state'] == 'active' else 2
                expiry = owner.get('until', 0)
                # A literal epoch expiry has already passed. Zero on the wire means absent.
                if owner.get('until') == 0:
                    owner_code = 2
            obligations.append((4, [active_code, owner_code, expiry, now]))
            obligations.append((5, [active_code, a.get('reviewDue', 0), now]))
        outcomes = self.evaluate(obligations)
        require(len(outcomes) == len(obligations), 'incomplete native result')
        state = {'inconclusive': 0, 'supported': 1, 'exception': 2}
        for n, (key, a) in enumerate(self.assets.items()):
            owner_check = state[outcomes[2*n]]
            review_check = state[outcomes[2*n+1]]
            active=a['state']=='active'
            if a['state']=='unknown':
                self.issue('unknown-state',key,'gap',a,'Obtain the authoritative lifecycle state.')
            owner=self.get('person',a.get('owner')); backup=self.get('person',a.get('backup'))
            live=self.fresh(a)
            successor=backup and relevant(backup,now) and a['backup']!=a.get('owner')
            usage=self.activities[key]
            last=max([x['at'] for x in usage if x['outcome'] in ('success','delivered')]+[a.get('lastUsed',0)])
            due=a.get('reviewDue')
            if not live:self.issue('stale-inventory',key,'high',a,'Refresh inventory before relying on this record.')
            if active and a.get('sponsor'):
                sp=self.get('person',a['sponsor'])
                if not sp or not relevant(sp,now):
                    self.issue('sponsor-gap',key,'high',a,'Obtain current sponsor eligibility separately from ownership.')
            if active and owner_check != 1:
                self.issue('orphan' if owner else 'ownership-gap',key,'high' if owner else 'medium',a,
                    'Obtain a current owner acceptance. A backup is a referral only.',
                    a['backup'] if successor else self.cfg['team'])
            if active and not successor and a.get('owner'):
                self.issue('succession',key,'medium',a,'Confirm an independent eligible successor.')
            if active and review_check != 1:
                self.issue('periodic-review',key,'medium' if due else 'gap',a,'Certification due.' if due else 'Obtain review schedule.')
            if active and last and now-last>self.cfg['dormant']:
                self.issue('dormancy-review',key,'medium',a,'Check recent use outside observed sources before retirement.')
            if a['mode']=='disconnected':
                self.issue('manual-verification',key,'high',a,'Obtain a signed manual completion and separate target observation.')
            if a['type']=='resource' and (not a.get('checked') or now-a['checked']>86400):
                self.issue('historical-down' if a['state']=='failed' else 'resource-check-due',key,
                    'high' if a['state']=='failed' else 'gap',a,'Last connector check is old or unavailable. A fresh inventory export does not retest the resource.',detail={'lastCheck':a.get('checked'),'recordedState':a['state']})
            elif a['state']=='failed':self.issue('resource-down',key,'high',a,'Investigate connector availability at source.')
            if last and not active and last>a['at']:
                self.issue('post-disable',key,'critical',a,'Investigate successful activity after the recorded state change.')
            if any(x.get('build') and a.get('build') and x['build']!=a['build'] and x['at']>=a['at'] for x in usage):
                self.issue('configuration-drift',key,'high',a,'Reconcile runtime build with the registered revision.')
            paths,lim=self.traverse(key)
            pending={g['resource'] for g in self.by['grant'].values() if g['asset']==key and g['state']=='pending'}
            for g in self.by['grant'].values():
                if g['asset']==key and relevant(g,now) and self.fresh(g):paths.setdefault(g['resource'],[g['id']])
            for pair,decision in self.separation(paths,pending):
                if decision in ('exception','pending'):
                    self.issue(('sod-effective-' if decision=='exception' else 'sod-proposed-')+digest(pair)[:8],
                        key,'high',a,'Potential separation of duties conflict. Usage is separate.',detail={'rights':pair})
            refs=[mark(a)]+[mark(i) for i in (owner,backup) if i]
            checks={'knownState':0 if a['state']=='unknown' else 2 if a['state']=='failed' else 1,'current':truth(live),'eligibleOwner':owner_check,
                    'reviewCurrent':review_check,'graphBound':0 if lim else 1}
            self.scores.append((3,list(checks.values())))
            refs.extend(mark(x) for x in self.rev[key] if x['rel'] in ('owns','backup','sponsor'))
            rows.append(dict(id=key,title=a.get('title',key),type=a['type'],mode=a['mode'],state=a['state'],
                source=a['_source'],engine=a.get('engine'),owner=a.get('owner'),backup=a.get('backup'),sponsor=a.get('sponsor'),
                lastUsed=last,uses=len(usage),revision=a.get('build'),checked=a.get('checked'),evidence=refs,at=a['at'],checks=checks))
        for f in self.by['cutoff'].values():recoveries.append(self.recovery(f))
        for x,v in zip(rows+recoveries,self.evaluate(self.scores),strict=True):
            x['verdict']=v
        for row in recoveries:
            if row['verdict']!='supported':
                self.issue('withdrawal-'+row['verdict'],row['asset'],'critical' if row['late'] or row['otherRoutes'] else 'high',
                    self.by['cutoff'][row['id']],'Reconcile issuer, original path, alternative credentials and independent target observations.',detail=row)
        issues=sorted(self.issues,key=lambda x:('critical high medium gap'.split().index(x['severity']),-x['at'],x['id']))
        return dict(at=now,assets=rows,coverage=self.coverage,issues=issues,recovery=recoveries,
                    totals=dict(assets=len(rows),events=sum(map(len,self.activities.values())),issues=len(issues),
                                critical=sum(x['severity']=='critical' for x in issues),
                                current=sum(x['status']=='current' for x in self.coverage),sources=len(self.coverage),
                                overdue=max([now-i['detail']['due'] for i in issues if i['rule']=='overdue-review']+[0])))

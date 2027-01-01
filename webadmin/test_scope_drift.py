import unittest
import kernel

class ScopeDriftTests(unittest.TestCase):
    def test_scope(self):
        rows=[dict(kind='asset',id=x) for x in ('a','b')]
        profile=dict(source='src',scope='assets',scope_version='v1')
        profile['population_digest']=kernel.population_digest(profile,rows)
        for bad in (rows[:1],rows[:1]*2,[rows[0],dict(kind='asset',id='c')]):
            with self.assertRaises(ValueError):
                kernel.check_scope(profile,dict(scope_version='v1',facts=bad))
        for field in ('source','scope','scope_version'):
            other={**profile,field:'different'}
            with self.assertRaises(ValueError):
                kernel.check_scope(other,dict(scope_version=other['scope_version'],facts=rows))
        kernel.check_scope(profile,dict(scope_version='v1',facts=rows[::-1]))

import test_governance as fixture
import json, importlib, os
from pathlib import Path
from datetime import datetime, timezone

class EventTests(unittest.TestCase):
    setUp=fixture.TestGovernance.setUp
    post=fixture.TestGovernance.post
    issue=fixture.TestGovernance.issue
    def configure(self,**changes):
        path=Path(os.environ['MW_STATE'])/'governance.json'
        cfg=json.loads(path.read_text())
        docs=Path(__file__).resolve().parents[1]/'docs'
        text=(docs/'operations.md').read_text().split('## Versioned inventory')[1]
        profile=json.loads(text.split('```json')[1].split('```')[0])
        for name in ('openapi','asyncapi'):
            self.assertIn('scope_version',json.dumps(json.loads((docs/(name+'.json')).read_text())))
        profile.update(changes)
        cfg['sources']['source']=profile
        path.write_text(json.dumps(cfg))
        self.client=importlib.reload(self.module).app.test_client()
        self.assertEqual(self.client.get('/readyz',base_url=json.loads((path.parent/'config.json').read_text())['url']).status_code,200)
    def message(self,key,offset=0):
        return dict(specversion='1.0',id=key,source='urn:mw:local',type='ai.midwarden.inventory.v1',
            datacontenttype='application/json',time=datetime.fromtimestamp(self.t+offset,timezone.utc).isoformat(),
            data=dict(scope='workloads',scope_version='v1',observed=self.t+offset,complete=True,
                facts=[dict(id=i,kind='asset',state='active',type='service',mode='managed',at=self.t) for i in ('service','second')]))
    def ingest(self):
        self.assertTrue(self.post('/events',self.message('first'),'source')['updated'])
    def test_invalid(self):
        for bad in [dict(unknown=True),dict(scope_version=' '),dict(scope_version=2),dict(scope_version='a'*129),dict(population_digest='A'*64),dict(population_digest=1),dict(population_digest='x'),dict(gate=False)]:
            with self.assertRaises(ValueError):self.configure(**bad)
        self.configure()
        for k in ['source','scope','scope_version','population_digest']:
            p=self.module.settings['sources']['source'].copy()
            del p[k]
            with self.assertRaises(ValueError):kernel._trusted_minimum_by_kind(p)
    def test_bad_events(self):
        self.configure()
        for n in range(11):
            d=self.message('bad'+str(n))
            data=d['data']
            rows=data['facts']
            if n==0:del data['scope_version']
            if n==1:data['scope_version']='other'
            if n==2:data['scope_version']=3
            if n==3:rows.pop()
            if n==4:rows.append(dict(rows[0],id='added'))
            if n==5:rows[0]['id']='other'
            if n==6:rows.append(rows[0])
            if n==7:rows[0]['kind']='link'
            if n==8:data['complete']=False
            if n==9:data['scope']='wrong'
            if n==10:data['facts']=[None]
            self.post('/events',d,'source',400)
        with self.module.db() as c:
            for table in ('snapshots','envelopes'):
                self.assertEqual(c.execute("SELECT count(*) FROM "+table+" WHERE source='source'").fetchone()[0],0)
            self.assertEqual(c.execute("SELECT count(*) FROM history WHERE action='scope_drift'").fetchone()[0],11)
            self.assertEqual(c.execute("SELECT count(*) FROM audit WHERE action='scope_drift'").fetchone()[0],11)
            for row in c.execute("SELECT data FROM history WHERE action='scope_drift'"):
                self.assertEqual(json.loads(row[0]),{'reason':'scope validation failed'})
            self.assertTrue(kernel.verify(c)['valid'])
    def test_enforcement(self):
        self.configure()
        token=self.issue()
        policy=dict(context=self.request,subject=dict(type='identity',id='service'),action=dict(name='read'),resource=dict(type='resource',id='file'))
        def check(ok):
            self.assertIs(self.post('/invoke',self.request,token=token,status=200 if ok else 403)['decision'],ok)
            self.assertIs(self.post('/access/v1/evaluation',policy,'policy')['decision'],ok)
        check(True)
        equal=self.message('equal',0)
        equal['data']['facts'].pop()
        self.assertTrue(self.post('/events',equal,'source',400)['drift'])
        check(False)
        self.assertFalse(self.post('/events',self.message('same'),'source')['updated'])
        check(False)
        self.assertTrue(self.post('/events',self.message('recover',1),'source')['updated'])
        check(True)
        d=self.message('bad',1)
        d['data']['facts'].pop()
        self.post('/events',d,'source',400)
        check(False)
        self.assertTrue(self.post('/events',self.message('first'),'source')['duplicate'])
        check(False)
        d=self.message('restore',2)
        d['data']['facts'].reverse()
        self.assertTrue(self.post('/events',d,'source')['updated'])
        check(True)
        stale=self.message('bad',1)
        stale['data']['facts'].pop()
        self.post('/events',stale,'source',400)
        self.post('/events',dict(stale,id='late'),'source',400)
        check(True)
        self.configure(scope_version='v2')
        check(False)
        self.assertTrue(self.post('/events',d,'source')['duplicate'])
        check(False)
        d=self.message('rotate',3)
        d['data']['scope_version']='v2'
        p=self.module.settings['sources']['source']
        self.configure(scope_version='v2',population_digest=kernel.population_digest(p,d['data']['facts']))
        check(False)
        self.assertTrue(self.post('/events',d,'source')['updated'])
        check(True)
    def _dispatch_floor(self,when):
        from unittest.mock import patch
        self.configure()
        settings=self.module.settings
        settings['mode']='enforce'
        settings['routes']['internal'].update(enabled=True,mcp={})

        token=self.issue()
        calls=[]
        def drop():
            with self.module.db() as c:
                d=self.message('drop',1)
                d['data']['facts'].pop()
                self.assertTrue(kernel.event(c,'source',settings['sources']['source'],d)['drift'])
        def send(method,arguments):
            calls.append(method)
            if when=='during':drop()
            return {'content':[{'text':'fixture'}]}
        def rpc(*args):
            if when=='before':drop()
            return {'summary':'a'*64},send
        with patch.object(self.module.protocols,'rpc',rpc):
            answer=self.post('/invoke',self.request,token=token,status=200 if when=='never' else 403)
        self.assertEqual(calls,[] if when=='before' else ['tools/call'])
        with self.module.db() as c:
            phase=c.execute('SELECT phase FROM tasks').fetchone()[0]
        self.assertEqual(phase,dict(before='denied',during='withheld',never='released')[when])
        self.assertEqual('result' in answer,when=='never')
        self.assertIs(answer['decision'],when=='never')

    def test_before_dispatch(self):self._dispatch_floor('before')
    def test_during_dispatch(self):self._dispatch_floor('during')
    def test_covered_dispatch(self):self._dispatch_floor('never')


    def test_replay(self):
        self.configure()
        self.ingest()
        same=self.message('same')
        self.assertFalse(self.post('/events',same,'source')['updated'])
        changed=self.message('changed')
        changed['data']['facts'][0]['state']='disabled'
        self.post('/events',changed,'source',400)
        old=self.message('older',-1)
        for row in old['data']['facts']:row['at']-=1
        self.assertFalse(self.post('/events',old,'source')['updated'])
        self.assertTrue(self.post('/events',old,'source')['duplicate'])
        self.post('/events',self.message('older'),'source',400)
        with self.module.db() as c:
            self.assertEqual(c.execute("SELECT fingerprint FROM snapshots WHERE source='source'").fetchone()[0],kernel.digest(same['data']['facts']))

    def test_monitor(self):
        import runpy,sys
        from unittest.mock import patch
        self.configure()
        self.ingest()
        base=json.loads((Path(os.environ['MW_STATE'])/'config.json').read_text())['url']
        bad=self.message('bad',1)
        bad['data']['facts'].pop()
        for _ in range(2):self.assertEqual(self.post('/events',bad,'source',400),{'drift':True})
        self.post('/events',self.message('bad',2),'source',400)
        with self.module.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM history WHERE action='scope_drift'").fetchone()[0],1)
            self.assertTrue(kernel.verify(c)['valid'])
        events=self.client.get('/api/v1/events',base_url=base,headers={'Authorization':'Bearer monitor'}).json['events']
        self.assertEqual(sum(e['action']=='scope_drift' for e in events),1)
        spec=json.loads((Path(__file__).resolve().parents[1]/'docs/openapi.json').read_text())['paths']
        def schema(path,status):
            return spec[path]['post']['responses'][status]['content']['application/json']['schema']
        self.assertEqual(schema('/events','400')['properties']['drift']['enum'],[True])
        for expected in (1,0):
            if not expected:self.post('/events',self.message('restore',2),'source')
            cov=next(x for x in self.post('coverage',{})['items'] if x['id']=='source')
            self.assertIs(cov['shortfall'],bool(expected))
            self.assertIs(cov['partial'],bool(expected))
            fields=schema('/api/v1/coverage','200')['properties']['items']['items']
            self.assertTrue(set(fields['required'])<=cov.keys())
            self.assertEqual(fields['properties']['shortfall']['type'],'boolean')
            summary=self.post('summary',{})
            self.assertEqual(summary['source_shortfalls'],expected)
            base=json.loads((Path(os.environ['MW_STATE'])/'config.json').read_text())['url']
            self.assertEqual(self.client.get('/metrics',base_url=base).status_code,401)
            response=self.client.get('/metrics',base_url=base,headers={'Authorization':'Bearer monitor'})
            self.assertEqual(response.status_code,200)
            self.assertIn('midwarden_source_shortfalls '+str(expected),response.text.splitlines())
            cli=runpy.run_path(str(Path(__file__).resolve().parents[1]/'product/cli.py'))
            env=cli['main'].__globals__
            env['settings']['principals']['operator']={'token':'fixture'}
            env['client']=lambda url,*a: dict(held=[],integrity=dict(valid=True)) if url.endswith('maintain') else dict(summary,current=1,sources=1,critical=0)
            with patch.object(sys,'argv',['mwctl','maintenance']):
                if expected:
                    with self.assertRaises(SystemExit) as caught:cli['main']()
                    self.assertEqual(caught.exception.code,2)
                else:cli['main']()

    def test_validate_before_ignoring(self):
        self.configure()
        self.ingest()
        def state():
            with self.module.db() as c:
                return [[tuple(r) for r in c.execute('SELECT * FROM '+table)] for table in
                        ('history','binding','snapshots','envelopes','rejected')]
        for phase in (0,1):
            if phase:
                drift=self.message('drift',2)
                drift['data']['facts'].pop()
                self.post('/events',drift,'source',400)
            before=state()
            for n in range(9):
                offset=1 if phase else -1
                d=self.message('invalid%d-%d'%(phase,n),offset)
                data=d['data']
                for row in data['facts']:row['at']=self.t+offset
                f=data['facts'][0]
                if n==0:del data['observed']
                if n==1:data['observed']='bad'
                if n==2:data['observed']-=1
                if n==3:data['observed']+=3600
                if n==4:f['state']='bogus'
                if n==5:del f['state']
                if n==6:f['extra']='bad'
                if n==7:f['at']+=1
                if n==8:data['observed']=None
                self.post('/events',d,'source',400)
                self.assertEqual(state(),before)
            valid=self.message('valid%d'%phase,offset)
            for row in valid['data']['facts']:row['at']=self.t+offset
            self.assertFalse(self.post('/events',valid,'source')['updated'])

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
        for n in range(8):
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
            self.post('/events',d,'source',400)
        with self.module.db() as c:
            for table in ('snapshots','envelopes'):
                self.assertEqual(c.execute("SELECT count(*) FROM "+table+" WHERE source='source'").fetchone()[0],0)
            self.assertEqual(c.execute("SELECT count(*) FROM history WHERE action='scope_drift'").fetchone()[0],8)
            self.assertTrue(kernel.verify(c)['valid'])
    def test_enforcement(self):
        self.configure()
        token=self.issue()
        policy=dict(context=self.request,subject=dict(type='identity',id='service'),action=dict(name='read'),resource=dict(type='resource',id='file'))
        def check(ok):
            self.assertIs(self.post('/invoke',self.request,token=token,status=200 if ok else 403)['decision'],ok)
            self.assertIs(self.post('/access/v1/evaluation',policy,'policy')['decision'],ok)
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

# SPDX-License-Identifier: Apache-2.0
import json,time,tempfile,os,hashlib,importlib,unittest
from pathlib import Path

class TestGovernance(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root=Path(__file__).resolve().parents[1]
        path=Path(folder.name)
        os.environ['MW_STATE']=str(path)
        pin=hashlib.sha256((root/'midwarden').read_bytes()).hexdigest()
        cfg=dict(url='http://127.0.0.1:8787',session_key='throwaway',local_token='local',monitor_token='monitor',worker_sha256=pin)
        (path/'config.json').write_text(json.dumps(cfg))
        roles=['admin','owner','reviewer','reader','source','policy']
        settings=dict(principals={r:dict(role=r,token='disposable-test-principal-token-06-'+r) for r in roles},
                      routes=dict(internal=dict(tools=dict(summary='a'*64),actions=['read','write'])),
                      sources=dict(source=dict(ttl=600,gate=True,partial=False,scope='workloads',source='urn:mw:local',kinds=['asset','link'])))
        (path/'governance.json').write_text(json.dumps(settings))
        import app
        self.module=importlib.reload(app)
        self.client=self.module.app.test_client()
        self.scope=dict(asset='service',subject='service',resource='file',route='internal',tool='summary',action='read',
            purpose='report',session='sess',revision='v1',recipient='none',schema='a'*64,arguments={'record':'test'})
        self.t=int(time.time())
        self.request=dict(**self.scope,grant='g',run='run',request='r')
        self.nomination=dict(**self.scope,owner='owner',id='g',until=self.t+3600)
    def post(self,op,data,role='admin',status=200,token=None):
        path=op if op.startswith('/') else '/api/v1/'+op
        r=self.client.post(path,base_url='http://127.0.0.1:8787',json=data,headers={'Authorization':'Bearer '+(token or 'disposable-test-principal-token-06-'+role)},
                content_type='application/cloudevents+json' if op=='/events' else 'application/json')
        self.assertEqual(r.status_code,status,(path,r.status_code))
        return r.json
    def ingest(self):
        from datetime import datetime,timezone
        d=dict(specversion='1.0',id='ev',source='urn:mw:local',type='ai.midwarden.inventory.v1',datacontenttype='application/json',
               time=datetime.fromtimestamp(self.t,timezone.utc).isoformat(),
               data=dict(scope='workloads',observed=self.t,complete=True,
                   facts=[dict(id='service',kind='asset',state='active',type='service',mode='managed',at=self.t)]))
        self.assertTrue(self.post('/events',d,'source')['updated'])
        self.assertTrue(self.post('/events',d,'source')['duplicate'])
        self.post('/events',dict(d,type='bad'),'source',400)
    def issue(self):
        self.ingest()
        self.post('nominate',self.nomination)
        self.post('accept',dict(id='g',version=1),'admin',400)
        self.post('accept',dict(id='g',version=1),'owner')
        self.post('certify',dict(id='g',version=2),'admin',400)
        self.post('certify',dict(id='g',version=2),'reviewer')
        return self.post('rotate',dict(id='g',version=3))['credential']
    def test_workflow(self):
        token=self.issue()
        self.assertFalse(self.post('/invoke',self.request,token=token)['executed'])
        self.post('/invoke',dict(self.request,arguments={'record':'other'}),token=token,status=403)
        self.post('/invoke',dict(self.request,recipient='another'),token=token,status=403)
        self.post('rotate',dict(id='g',version=3),status=400)
        fresh=self.post('rotate',dict(id='g',version=4))['credential']
        self.post('/invoke',self.request,token=token,status=400)
        self.assertTrue(self.post('/invoke',self.request,token=fresh)['decision'])
        self.post('revoke',dict(id='g',version=5))
        self.post('/invoke',self.request,token=fresh,status=400)
        self.assertEqual(self.post('confirm',dict(id='g',version=6))['status'],'revoked')
        self.assertEqual(self.post('retire',dict(id='g',version=7))['status'],'retired')
        self.assertTrue(self.post('integrity',{})['valid'])
    def test_signoff(self):
        self.request['subject']=self.nomination['subject']='person'
        token=self.issue()
        self.assertEqual(self.post('/invoke',self.request,token=token,status=403)['verdict'],'pending')
        self.post('approve-task',dict(id='g',version=4,run='run',request='r'),'reviewer')
        self.assertTrue(self.post('/invoke',self.request,token=token)['decision'])
        self.post('/invoke',dict(self.request,run='another'),token=token,status=403)
    def test_roles(self):
        self.post('grants',{},'source',403)
        self.post('nominate',self.nomination,'reader',403)
        self.post('/events',{},'reader',403)
        self.post('summary',{},token='denied',status=401)
        res=self.post('/mcp',dict(id=1,jsonrpc='2.0',method='tools/list'),'reader')
        self.assertEqual(len(res['result']['tools']),8)
        self.assertIn('error',self.post('/mcp',dict(id=2,jsonrpc='2.0',method='tools/call',params=dict(name='midwarden_rotate')),'reader'))
    def test_target_change(self):
        token=self.issue()
        self.module.settings['routes']['internal']['actions']=['write']
        self.post('/invoke',self.request,token=token,status=403)
    def test_signed_signal_required(self):
        self.assertEqual(self.client.post('/signals',base_url='http://127.0.0.1:8787',data='bad',content_type='application/secevent+jwt').status_code,400)

    def test_maintenance(self):
        key=self.issue()
        with self.module.db() as db:db.execute("UPDATE grants SET due=?",(self.t-1,))
        self.post('/invoke',self.request,token=key,status=403)
        self.assertEqual(self.post('maintain',{})['held'],['g'])
        self.assertEqual(self.post('grants',{})['items'][0]['status'],'review')
        self.post('/invoke',self.request,token=key,status=400)
        url='http://127.0.0.1:8787'
        path='/api/v1/cloudevents'
        self.assertEqual(self.client.get(path,base_url=url).status_code,401)
        headers=dict(Authorization='Bearer monitor')
        data=json.loads(self.client.get(path,base_url=url,headers=headers).data)
        self.assertEqual(data[-1]['data']['action'],'review')
        self.assertFalse(json.loads(self.client.get(path+'?after='+str(data[-1]['data']['sequence']),base_url=url,headers=headers).data))
    def test_conflicting_duties(self):
        self.module.settings['policy']=dict(sod=[['read','write']])
        self.issue()
        self.post('nominate',dict(self.nomination,id='second',action='write'))
        self.post('accept',dict(id='second',version=1),'owner')
        self.post('certify',dict(id='second',version=2),'reviewer',400)
    def test_uncertain_operation(self):
        self.issue()
        with self.module.db() as db:
            db.execute("INSERT INTO tasks VALUES('testjob','g','job','a','uncertain',?,NULL)",(self.t-130,))
        self.post('revoke',dict(id='g',version=4))
        self.post('confirm',dict(id='g',version=5),status=400)
        self.post('reconcile',dict(id='testjob',reference='case',outcome='not-applied'))
        self.assertEqual(self.post('confirm',dict(id='g',version=5))['status'],'revoked')
    def test_no_directory_write_in_observe(self):
        self.module.settings['routes']['internal']['disableAccount']='service'
        self.issue()
        self.post('revoke',dict(id='g',version=4))
        self.post('confirm',dict(id='g',version=5),status=400)
    def test_audit_change(self):
        self.issue()
        with self.module.db() as db:db.execute("UPDATE history SET action='altered' WHERE seq=2")
        self.post('integrity',{},status=400)

    def test_floor_startup(self):
        file=self.module.STATE/'governance.json'
        original=file.read_text()
        cfg=json.loads(original)
        cfg['sources']['source']['minByKind']={'asset':1}
        file.write_text(json.dumps(cfg))
        with self.assertRaises(ValueError):importlib.reload(self.module)
        for bad in (True,-1,25001):
            cfg=json.loads(original)
            cfg['sources']['source']['minimumByKind']={'asset':bad}
            file.write_text(json.dumps(cfg))
            with self.assertRaises(ValueError): importlib.reload(self.module)
        for field in ['root','scim','unknown']:
            cfg=json.loads(original)
            if field=='root':cfg['minimumByKind']={'asset':1}
            if field=='scim':cfg['scim']={'minimumByKind':{'person':1}}
            if field=='unknown':cfg['sources']['source']['minimumByKind']={'person':1}
            file.write_text(json.dumps(cfg))
            with self.assertRaises(ValueError): importlib.reload(self.module)
        cfg=json.loads(original)
        for path,key in [('policy','minimumByKind'),('routes','minimumByKind'),
                         ('source','minimumByKinds'),('source','minimumbykind'),('source','minimumByKind')]:
            cfg=json.loads(original)
            obj=cfg.setdefault('policy',{}) if path=='policy' else cfg['routes']['internal'] if path=='routes' else cfg['sources']['source']
            obj[key]={'asset':1}
            if path=='source':obj['gate']=False
            file.write_text(json.dumps(cfg))
            with self.assertRaises(ValueError):importlib.reload(self.module)
        cfg=json.loads(original)
        example=(Path(__file__).resolve().parents[1]/'docs/operations.md').read_text().split('Merge this entry into the sources object')[1].split('```json')[1].split('```')[0]
        cfg['sources']['source']=json.loads(example)['inventory']
        file.write_text(json.dumps(cfg))
        app=importlib.reload(self.module).app
        self.assertEqual(app.test_client().get('/readyz',base_url='http://127.0.0.1:8787').status_code,200)

    def test_floor_enforcement(self):
        from datetime import datetime,timezone
        profile=self.module.settings['sources']['source']
        profile['minimumByKind']={'asset':1}
        token=self.issue()
        policy=dict(context=self.request,subject=dict(type='identity',id='service'),
                    action=dict(name='read'),resource=dict(type='resource',id='file'))
        def check(allowed):
            result=self.post('/invoke',self.request,token=token,status=200 if allowed else 403)
            self.assertIs(result['decision'],allowed)
            self.assertIs(self.post('/access/v1/evaluation',policy,'policy')['decision'],allowed)
        check(True)
        profile['minimumByKind']['asset']=2
        check(False)
        d=dict(specversion='1.0',id='restored',source='urn:mw:local',type='ai.midwarden.inventory.v1',
               datacontenttype='application/json',time=datetime.fromtimestamp(self.t+1,timezone.utc).isoformat(),
               data=dict(scope='workloads',observed=self.t+1,complete=True,
                   facts=[dict(id=i,kind='asset',state='active',type='service',mode='managed',at=self.t)
                          for i in ('service','second')]))
        self.assertTrue(self.post('/events',d,'source')['updated'])
        check(True)

    def _dispatch_floor(self,when):
        from unittest.mock import patch
        settings=self.module.settings
        settings['mode']='enforce'
        settings['routes']['internal'].update(enabled=True,mcp={})
        settings['sources']['source']['minimumByKind']={'asset':1}
        token=self.issue()
        calls=[]
        def drop():
            with self.module.db() as c:
                self.module.k.snapshot(c,'source',[],self.t+1,'source',self.t+1)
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

    def test_shortfall_monitoring(self):
        from unittest.mock import patch
        import runpy,sys
        self.ingest()
        profile=self.module.settings['sources']['source']
        for minimum,partial,expected in [(2,False,1),(1,False,0),(0,True,0)]:
            profile.update(minimumByKind={'asset':minimum},partial=partial)
            summary=self.post('summary',{})
            self.assertEqual(summary['source_shortfalls'],expected)
            base='http://127.0.0.1:8787'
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

    def test_second_gate_independent_of_asset(self):
        token=self.issue()
        self.module.settings['sources']['directory']=dict(
            kinds=['person'],ttl=600,partial=False,gate=True,minimumByKind={'person':1})
        policy=dict(context=self.request,subject=dict(type='identity',id='service'),
                    action=dict(name='read'),resource=dict(type='resource',id='file'))
        person=dict(kind='person',id='other',state='active',at=self.t)
        for step,rows in enumerate([[],[person]]):
            stamp=self.t+step
            with self.module.db() as c:
                self.module.k.snapshot(c,'directory',rows,stamp,'directory',stamp)
            coverage={x['id']:x for x in self.post('coverage',{})['items']}
            self.assertEqual(coverage['directory']['status'],'current')
            self.assertFalse(coverage['source']['partial'])
            self.assertEqual(coverage['directory']['shortfall'],not rows)
            result=self.post('/invoke',self.request,token=token,status=200 if rows else 403)
            self.assertIs(result['decision'],bool(rows))
            self.assertIs(self.post('/access/v1/evaluation',policy,'policy')['decision'],bool(rows))

    def test_openapi_population_outputs(self):
        paths=json.loads((Path(__file__).resolve().parents[1]/'docs/openapi.json').read_text())['paths']
        def check(obj,schema):
            self.assertIs(type(obj),dict(object=dict,array=list,integer=int,boolean=bool,string=str)[schema['type']])
            if 'minimum' in schema:self.assertGreaterEqual(obj,schema['minimum'])
            if 'enum' in schema:self.assertIn(obj,schema['enum'])
            if type(obj) is list:
                for row in obj:check(row,schema['items'])
            if type(obj) is dict:
                self.assertTrue(set(schema.get('required',[]))<=set(obj))
                if schema.get('additionalProperties') is False:
                    self.assertTrue(set(obj)<=set(schema['properties']))
                for key,sub in schema.get('properties',{}).items():
                    if key in obj:check(obj[key],sub)
        self.ingest()
        def response_schema(op):
            return paths['/api/v1/'+op]['post']['responses']['200']['content']['application/json']['schema']
        for rows in [[],None,[{}]]:
            self.module.settings['targetEvidence']=rows
            check(self.post('report',{}),response_schema('report'))
        summary=response_schema('summary')
        coverage=response_schema('coverage')
        row=coverage['properties']['items']['items']
        for spec,key,kind in [(summary,'source_shortfalls','integer'),(row,'shortfall','boolean'),
                              (row,'partial','boolean'),(row,'gate','boolean'),(row,'status','string')]:
            self.assertIn(key,spec['required'])
            self.assertEqual(spec['properties'][key]['type'],kind)
        self.assertEqual(summary['properties']['source_shortfalls']['minimum'],0)
        for floor in (2,1):
            self.module.settings['sources']['source']['minimumByKind']={'asset':floor}
            totals=self.post('summary',{})
            report=self.post('coverage',{})
            check(totals,summary)
            check(report,coverage)
            self.assertEqual(totals['source_shortfalls'],floor-1)
            item=next(v for v in report['items'] if v['id']=='source')
            self.assertIs(item['shortfall'],floor==2)
            self.assertIs(item['partial'],floor==2)

    def test_receipt_access(self):
        text=(Path(__file__).resolve().parents[1]/'docs/operations.md').read_text()
        example=json.loads(text.split('## Target evidence in the operational report')[1].split('```json')[1].split('```')[0])
        config=Path(os.environ['MW_STATE'])/'governance.json'
        config.write_text(json.dumps(dict(json.loads(config.read_text()),**example)))
        self.module=importlib.reload(self.module)
        self.client=self.module.app.test_client()
        for role in ['admin','reader','owner','reviewer']:
            report=self.post('report',{},role)
            self.assertEqual(report['targetEvidence'],dict(unverified=1,unknown=0,invalid_batch=False))
            self.assertNotIn('opaque-ref',json.dumps(report))
        for role in ['source','policy']:
            self.post('report',{},role,403)
        self.post('report',{},token='denied',status=401)

if __name__=='__main__':unittest.main()

"""Offline contract and policy regressions using the actual compiled Rattle engine.
Never import test cases into the running site. Run with PYTHONPATH=. python3 tests/acceptance.py
"""
import json,unittest,os
from contract import *
from rules import Evidence

T=10000
P=dict(team='operations',window=300,dormant=7776000,rotate=604800,sod=[['approve-payment','release-payment']],egress={},sensitive=['write','export'])
C=[dict(kinds=['observation'],stages=['issuer','issuance','target','integrity'],id='test',status='current',conflict=False,at=T)]
def f(kind,id,**x):
    value=dict(kind=kind,id=id,at=x.pop('at',100),**x)
    validate(value,T,TYPES)
    return dict(value,_source=kind,_seq=1)
def e(*facts):
    return Evidence(facts,C,T,P,evaluate=lambda x:native(x,'.bin/mw-native'))
def codes(*facts):return {x['rule'] for x in e(*facts).report()['issues']}
A=f('asset','agent',type='agent',state='active',mode='managed',owner='owner',backup='backup',build='v2')
CTX=dict(asset='agent',subject='user',capacity='delegated',org='vendor',engagement='B',purpose='audit',action='read',
    target='files',resource='file',revision='r1',recipient='none',tool='view',build='v2',**{'class':'internal'})
G=f('grant','g',**CTX,start=1,until=10200,state='active',mfa='required',approval='required',scope='r')
L=f('login','login',at=T-20,subject='user',issuer='idp',state='active',until=10300,strength=2)
E=f('engagement','B',subject='user',sponsor='s',org='vendor',purpose='audit',start=90,until=11000,state='active')
S=f('person','s',state='active')
B=f('approval','ok',**CTX,at=9800,actor='supervisor',request='task',until=10300,state='approved')
R=dict(**CTX,grant='g',route='r',login='login',approval='ok',request='task')
class Test(unittest.TestCase):
    def test23(self):
        self.assertIn('unmatched-runtime',codes(f('activity','e',asset='unknown',action='run',outcome='success')))
    def test24(self):
        items=e(dict(A,_stale=True),f('person','owner',state='disabled'),f('person','backup',state='disabled')).report()['issues']
        self.assertEqual(next(i['owner'] for i in items if i['rule']=='orphan'),P['team'])
    def test25(self):
        t=f('change','certificate',state='pending',asset='agent',operation='credential',credentialType='x509',request='r')
        self.assertIn('fulfilment-pending',codes(A,t))
        self.assertIn('readback-needed',codes(A,dict(t,state='closed')))
    def proof(self,*extra):
        scope=dict(asset='agent',target='db',action='read',resource='x',route='m',grant='g',credential='c')
        c=f('cutoff','cut',**scope,control='other',effective=9800,deadline=9900,until=10200,state='approved')
        def o(ref,stage,at,outcome='success',**opts):
            return f('observation',ref,stage=stage,at=at,outcome=outcome,**{**scope,**opts})
        ctrl=dict(asset='other',credential='d',grant='h')
        obs=[o('base','target',9700),o('apply','issuer',9805,cutoff='cut'),o('deny','target',9810,'denied',reason='withdrawn'),
            o('mint','issuance',9812,'denied',reason='withdrawn'),o('old','target',9790,**ctrl),o('new','target',9811,**ctrl),
            o('ok','integrity',9812,reason='unchanged')]
        return c,obs,o
    def test26(self):
        c,obs,o=self.proof()
        def verdict(ev):
            return e(c,*ev).report()['recovery'][0]['verdict']
        self.assertEqual(verdict(obs),'supported')
        for i in range(len(obs)):self.assertNotEqual(verdict(obs[:i]+obs[i+1:]),'supported')
        self.assertEqual(verdict(obs+[o('late','target',9930),o('later','target',9940,'denied',reason='withdrawn')]),'exception')
        self.assertEqual(verdict(obs+ [o('alt','target',9901,credential='second')]),'path_only')
    def test27(self):
        links=[f('link','a',src='agent',rel='runs_as',dst='acct'),f('link','b',src='other',rel='runs_as',dst='acct'),
               f('link','right',src='acct',rel='access',dst='approve-payment')]
        self.assertIn('other',e(*links).impact('agent','remove','a')['consumers'])
        self.assertTrue(e(*links).impact('agent','add',{'rel':'access','dst':'release-payment'})['conflicts'])
        self.assertTrue(any(k.startswith('sod-proposed') for k in codes(A,*links,dict(G,state='pending',resource='release-payment'))))
    def test28(self):
        a=dict(E,id='A',until=T)
        engine=e(A,S,E,a,G,L,B)
        self.assertEqual(engine.authorize(R)['effect'],'permit')
        self.assertEqual(engine.authorize(dict(R,engagement='A'))['effect'],'deny')
        self.assertEqual(e(A,S,a,dict(G,engagement='A'),L,dict(B,engagement='A')).authorize(dict(R,engagement='A'))['effect'],'deny')
    def test29(self):
        for k in ('recipient','revision','tool','build','purpose','resource','request','login','route'):
            self.assertEqual(e(A,S,E,G,L,B).authorize(dict(R,**{k:'different'}))['effect'],'deny')
        self.assertEqual(e(A,S,E,G,dict(L,at=100),B,dict(L,id='new')).authorize(R)['effect'],'deny')
        read=f('operation','read',**dict(R,recipient='ext'),outcome='success',at=T,stage='read')
        self.assertIn('delivery-unknown',codes(read))
    def test30(self):
        c,obs,o=self.proof()
        v=e(c,o('gate','gateway',9850,'denied'),o('alt','target',9941,route='direct')).report()['recovery'][0]
        self.assertEqual(v['otherRoutes'],['direct']);self.assertEqual(v['verdict'],'inconclusive')
    def test31(self):
        self.assertIn('residual-admin',codes(f('privilege','p',subject='operator',asset='agent',state='disabled',group='absent',api='present')))
    def test32(self):
        with self.assertRaises(ValueError):validate(dict(kind='login',id='e',at=T),T,['asset'])
        with self.assertRaises(ValueError):validate(dict(kind='asset',id='x',at=T,type='agent',state='active',mode='managed',environment='prod'),T,TYPES)
        self.assertEqual(e(A,S,E,G,L,B,dict(B,actor='other')).authorize(R)['effect'],'deny')
    def test_partial_never_permits(self):
        engine=e(A,S,E,G,L,B)
        engine.coverage=[dict(C[0],partial=True,gate=True)]
        self.assertEqual(engine.authorize(R)['effect'],'deny')
        c,obs,o=self.proof()
        engine=e(c,*obs)
        engine.coverage=[dict(C[0],partial=True,gate=True,limitNote='incomplete')]
        self.assertEqual(engine.report()['recovery'][0]['verdict'],'inconclusive')
    def test_unknown_privilege(self):
        self.assertNotIn('residual-admin',codes(f('privilege','p',subject='operator',asset='agent',state='active',group='unknown',role='present')))
    def test_native(self):
        self.assertEqual(native([(1,[1]),(1,[0]),(3,[2]),(1,[3]),(2,[2])],'.bin/mw-native'),
            ['supported','inconclusive','exception','conflict','pending'])
if __name__=='__main__':unittest.main(verbosity=2)


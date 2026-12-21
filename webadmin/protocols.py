# SPDX-License-Identifier: Apache-2.0
"""Bounded protocol adapters. Only operator configuration supplies endpoints or trust roots."""
from pathlib import Path
from urllib.parse import urlsplit, quote
import json, re, secrets, subprocess, time
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from joserfc import jwt
from joserfc.jwk import RSAKey
from contract import canonical, loads, ident, digest, require
from interop import directory

REVOKED='https://schemas.openid.net/secevent/caep/event-type/session-revoked'
TOKEN='urn:ietf:params:oauth:token-type:access_token'
PATCH='urn:ietf:params:scim:api:messages:2.0:PatchOp'

def call(conf, path='', method='GET', body=None, form=None, headers=None, auth=None, allowed=(200,)):
    base=conf['url'].rstrip('/')
    url=urlsplit(base)
    require(url.scheme=='https' and url.hostname and not url.username and not url.password
            and not url.query and not url.fragment and (not path or path.startswith('/')))
    h={'Accept':'application/json'}
    if 'token' in conf:h['Authorization']='Bearer '+conf['token']
    h.update(headers or {})
    with requests.Session() as session:
        session.trust_env=False
        cert=None
        if 'svid' in conf:
            verify_svid(conf['svid'])
            cert=(conf['svid']['cert'],conf['svid']['key'])
        with session.request(method,base+path,headers=h,json=body,data=form,auth=auth,cert=cert,
                             verify=conf.get('ca') or True,timeout=(3,7),stream=True,allow_redirects=False) as r:
            require(r.status_code in allowed,'upstream refused')
            data=bytearray()
            for block in r.iter_content(16384):
                data.extend(block)
                require(len(data)<=4194304,'response too large')
            if not data:
                require(r.status_code in (202,204))
                return {},r.headers
            require(r.headers.get('Content-Type','').split(';')[0].strip().lower() in
                    ('application/json','application/scim+json','application/cloudevents+json'))
            return loads(data.decode('utf8')),r.headers

def verify_svid(settings):
    cert=Path(settings['cert'])
    leaf=x509.load_pem_x509_certificate(cert.read_bytes())
    san=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    ids=san.value.get_values_for_type(x509.UniformResourceIdentifier)
    require(len(ids)==1 and (len(leaf.subject)>0 or san.critical))
    identity=ids[0]
    require(re.fullmatch(r'spiffe://[a-z0-9._-]+(?:/[A-Za-z0-9._-]+)+',identity)
            and all(p not in ('.','..') for p in identity.split('/')[3:])
            and identity==settings['id'] and urlsplit(identity).hostname==settings['domain'])
    bc=leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
    ku=leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    require(not bc.ca and ku.digital_signature and not ku.key_cert_sign and not ku.crl_sign)
    try:
        eku=leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        require(ExtendedKeyUsageOID.CLIENT_AUTH in eku and ExtendedKeyUsageOID.SERVER_AUTH in eku)
    except x509.ExtensionNotFound: pass
    cmd=['openssl','verify','-no-CAfile','-no-CApath','-no-CAstore','-trusted',settings['bundle'],'-purpose','sslclient']
    if settings.get('intermediates'):cmd+=['-untrusted',settings['intermediates']]
    subprocess.run(cmd+[str(cert)],check=True,timeout=5,capture_output=True)
    key=serialization.load_pem_private_key(Path(settings['key']).read_bytes(),password=None)
    require(key.public_key()==leaf.public_key())
    return dict(id=identity,expires=int(leaf.not_valid_after_utc.timestamp()),
                fingerprint=leaf.fingerprint(hashes.SHA256()).hex())

def scim(conf,evaluate):
    return directory(lambda p:call(conf,p,headers={'Accept':'application/scim+json'})[0],evaluate)

def disable(conf,account):
    # No general purpose directory writes. Require explicit per-account opt-in.
    require(account in conf['disableAccounts'] and conf.get('allowDisable') is True)
    path='/Users/'+quote(ident(account),safe='')
    user,headers=call(conf,path)
    require(user['id']==account and type(user['active']) is bool)
    if user['active']:
        require(headers.get('ETag'))
        call(conf,path,'PATCH',dict(schemas=[PATCH],Operations=[dict(op='replace',path='active',value=False)]),
             headers={'Content-Type':'application/scim+json','If-Match':headers['ETag']},allowed=(200,204))
    current,_=call(conf,path,headers={'Cache-Control':'no-cache'})
    require(current['id']==account and current['active'] is False)
    return dict(account=account,active=False,at=int(time.time()))

def claims(encoded,conf,typ):
    require(type(encoded) is str and 1<=len(encoded)<=32768)
    key=RSAKey.import_key(Path(conf['publicKey']).read_bytes())
    signed=jwt.decode(encoded,key,algorithms=['RS256'])
    require(signed.header.get('typ') in typ)
    c=signed.claims
    now=int(time.time())
    require(c['iss']==conf['issuer'] and (c['aud']==conf['audience'] or
            type(c['aud']) is list and conf['audience'] in c['aud']))
    require(type(c['iat']) is int and c['iat']<=now+15 and c.get('nbf',0)<=now
            and c.get('exp',now+1)>now)
    return c

def session_signal(encoded,conf):
    c=claims(encoded,conf,('secevent+jwt','application/secevent+jwt'))
    require(c['iat']>=time.time()-conf.get('maxAge',300) and set(c['events'])=={REVOKED})
    require(c['sub_id']['format']=='opaque')
    t=c['events'][REVOKED].get('event_timestamp',c['iat'])
    require(type(t) is int and 0<t<=c['iat']+15)
    return ident(c['jti']),ident(c['sub_id']['id']),t

def exchange(conf,subject_token,subject,actor_token=None):
    form=dict(grant_type='urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token_type=TOKEN,subject_token=subject_token,requested_token_type=TOKEN,
        audience=conf['audience'])
    if conf.get('scope'):form['scope']=conf['scope']
    if actor_token:form.update(actor_token=actor_token,actor_token_type=TOKEN)
    r,_=call(conf,method='POST',form=form,auth=(conf['clientId'],conf['clientSecret']))
    require(r['issued_token_type']==TOKEN and r['token_type'].lower()=='bearer')
    c=claims(r['access_token'],conf,('JWT','at+jwt'))
    require(c['sub']==subject and c.get('azp',c.get('client_id'))==conf['clientId'])
    require(0<c['exp']-time.time()<=conf.get('maxLifetime',600))
    scopes=set(c.get('scope','').split())
    require(scopes<=set(conf['allowedScopes']) and set(conf.get('scope','').split())<=scopes)
    actors=[]
    act=c.get('act')
    while act is not None:
        require(type(act) is dict and len(actors)<8)
        actors.append(ident(act['sub']))
        act=act.get('act')
    if actor_token or conf.get('actor') or actors:
        require(actors and actors[0]==conf['actor'])
    return r['access_token'],dict(subject=subject,actors=actors,expires=c['exp'],scope=sorted(scopes))

def policy(conf,request,ref):
    d,_=call(conf,'/access/v1/evaluation','POST',request,headers={'X-Request-ID':ref})
    require(type(d.get('decision')) is bool and 'evaluations' not in d)
    return d['decision']

def rpc(conf,token=None):
    # Streamable HTTP JSON response profile. Preserve negotiated session and request IDs.
    headers={'Accept':'application/json, text/event-stream'}
    if token:headers['Authorization']='Bearer '+token
    def send(method,params,notify=False):
        ref=secrets.token_hex(16)
        data=dict(jsonrpc='2.0',method=method,params=params)
        if not notify:data['id']=ref
        d,h=call(conf,method='POST',body=data,headers=headers,allowed=(202,204) if notify else (200,))
        if notify:return
        require(d.get('jsonrpc')=='2.0' and d.get('id')==ref and 'error' not in d and type(d['result']) is dict)
        if method=='initialize':
            if 'Mcp-Session-Id' in h:headers['Mcp-Session-Id']=h['Mcp-Session-Id']
            version=d['result']['protocolVersion']
            require(version in ('2025-11-25','2025-06-18','2025-03-26'))
            headers['MCP-Protocol-Version']=version
        return d['result']
    start=send('initialize',dict(protocolVersion='2025-11-25',clientInfo=dict(name='midwarden',version='0.6.0'),capabilities={}))
    require('tools' in start['capabilities'])
    send('notifications/initialized',{},True)
    listing=send('tools/list',{})
    require(not listing.get('nextCursor'))
    tools={x['name']:digest(x) for x in listing['tools']}
    require(len(tools)==len(listing['tools']))
    return tools,send

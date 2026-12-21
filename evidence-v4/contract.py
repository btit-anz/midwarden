# SPDX-License-Identifier: Apache-2.0
"""Wire contract. Only metadata identifiers, bounded timestamps and enumerations."""
import hashlib, json, re, struct, subprocess, os, datetime
from pathlib import Path
ID=r'[a-zA-Z0-9][a-zA-Z0-9_./:@+-]{0,127}'
def require(ok, reason='invalid request'):
    if not ok: raise ValueError(reason)
def ident(s):
    require(type(s) is str and re.fullmatch(ID,s) and '..' not in s and not s.startswith(('eyJ','Bearer','ghp_','sk-','xoxb-')),'invalid identifier')
    return s
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
def digest(x):
    return hashlib.sha256(canonical(x).encode()).hexdigest()
def pairs(p):
    require(len(dict(p))==len(p),'duplicate field')
    return dict(p)
def loads(s):return json.loads(s,object_pairs_hook=pairs)
def stamp(t):
    return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC') if t else 'Unknown'
# Required and optional fields by kind. No arbitrary attributes.
CONTEXT='asset subject capacity org engagement purpose action target resource revision recipient class tool build'
TYPES={
 'asset':('type mode state','title owner backup sponsor application reviewDue lastUsed engine build checked'),
 'assignment':('subject resource type',''),
 'scopeConsent':('subject application scope',''),
 'issuerSession':('subject type',''),
 'modelUse':('action outcome',''),
 'receipt':('asset action stage outcome count',''),
 'person':('state','until'),
 'link':('src rel dst','start until state'),
 'credential':('asset type state','issuer start until successor parent owner purpose'),
 'engagement':('org subject sponsor purpose start until state',''),
 'grant':(CONTEXT+' start until state','mfa maxAge approval channel scope credential'),
 'login':('subject issuer state until','strength methods'),
 'approval':(CONTEXT+' actor request until state',''),
 'operation':(CONTEXT+' request grant route stage outcome','credential reason login approval channel attempt'),
 'activity':('asset action outcome','sourceRef target build revision'),
 'review':('asset state due category','reviewer grant request decision campaign'),
 'change':('asset operation state','credentialType request grant initiator effective'),
 'cutoff':('asset target action resource route grant credential control effective deadline until state','engagement'),
 'observation':('asset target action resource route grant credential stage outcome','reason cutoff'),
 'privilege':('subject asset state','until group role session api emergency reviewer type'),
 'coverage':('type operation mode state','scope count')
}
EVENTS={'receipt','modelUse','activity','operation','observation','login','approval'}
ENUM={
 'mode':'managed integrated disconnected manual partial automatic unsupported',
 'capacity':'partner delegated autonomous',
 'state':'active disabled pending expired revoked accepted applied denied rejected closed failed deleted unknown missing suspended dormant approved final requested inactive fulfilled complete incomplete',
 'rel':'reports invoke configure delegate runs_as owns sponsor grants access member backup controls receives depends',
 'outcome':'success denied timeout error pending unknown delivered failed allowed observed',
 'stage':'gateway issuance issuer target delivery read commit integrity tool control',
 'category':'periodic dormant orphan event high-risk exception',
 'mfa':'required optional','approvalMode':'required optional','emergency':'yes no',
 'group':'present absent unknown','session':'present absent unknown','api':'present absent unknown','role':'present absent unknown'
}
INTS=set('checked at observed effective deadline due until start maxAge strength count reviewDue lastUsed'.split())
def validate(f, now, allowed):
    require(isinstance(f,dict) and f.get('kind') in allowed and f['kind'] in TYPES,'source cannot assert kind')
    kind=f['kind']
    required,optional=TYPES[kind]
    required=set(required.split())|{'kind','id','at'}
    require(required<=f.keys()<=required|set(optional.split())|{'observed'},'schema violation: '+kind)
    for k,v in f.items():
        if k in INTS:
            require(type(v) is int and 0<=v<4102444800,'invalid time or number')
        elif k=='title':
            require(isinstance(v,str) and re.fullmatch(r"[\w .,&()'’/+-]{1,76}",v),'invalid display label')
        else:
            ident(v)
            if k in ENUM:require(v in ENUM[k].split(),'invalid '+k)
    require(0<f['at']<=f.get('observed',f['at'])<=now+5,'invalid observation time')
    if kind in ('grant','engagement'):require(f['start']<f['until'],'empty interval')
    if kind=='grant':
        require(f.get('approval','required') in ('required','optional'))
        require(0<f.get('maxAge',300)<=86400)
    if kind=='cutoff':require(f['effective']<=f['deadline'] and f['effective']<f['until'] and f['control']!=f['asset'])
    if kind=='operation':require(f['stage'] in ('gateway','tool','read','commit','delivery','target'))
    return f

def decision_inputs(a):
    require(1<=len(a)<=14 and all(type(x) is int and 0<=x<=3 for x in a))
    return a+[1]*(14-len(a))
VERDICTS=['inconclusive','supported','exception','pending','conflict','path_only']
def frame(kind, values):
    require(type(kind) is int and 1 <= kind <= 15)
    if kind >= 8:
        count = (4,4,6,5,12,14,10,6)[kind-8]
        require(len(values)==count and all(type(x) is int and 0<=x<=4294967295 for x in values))
        fields = list(values) + [0] * (14-count)
    elif kind in (4, 5):
        count = 4 if kind == 4 else 3
        require(len(values) == count and all(type(x) is int and 0 <= x < 4102444800 for x in values))
        require(values[0] in (0, 1, 2))
        if kind == 4:
            require(values[1] in (0, 1, 2))
        fields = list(values) + [0] * (14 - count)
    else:
        if kind in (6, 7):
            require(len(values) == 3)
        fields = decision_inputs(values)
    return struct.pack('<16I', 0x4d570003, kind, *fields)


def native(batch, binary=None):
    """Only closed typed propositions enter the native engine."""
    if not batch:return []
    if batch[0][0] == 31:
        require(len(batch)==1)
        return walk(*batch[0][1],binary=binary)
    payload=b''.join(frame(kind,v) for kind,v in batch)
    require(len(payload)<=8388608)
    raw=execute(payload,binary)
    require(len(raw)==len(batch)*4,'native output length')
    return [VERDICTS[n[0]] for n in struct.iter_unpack('<I',raw)]

def execute(payload,binary):
    path=Path(binary or Path(__file__).resolve().with_name('mw-native')).resolve()
    run=subprocess.run([str(path)],input=payload,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                       check=True,cwd='/',timeout=12,env={'LANG':'C'},close_fds=True)
    return run.stdout

def walk(start, edges, reverse=False, binary=None):
    # Intern names without hashing. The native worker selects the parent edge.
    vertices={start:0}
    relations='invoke delegate runs_as grants member access depends'.split()
    encoded=bytearray()
    require(len(edges)<=100000)
    for link in edges:
        a,b=[vertices.setdefault(link[k],len(vertices)) for k in ('src','dst')]
        rel=link['rel']
        encoded.extend(struct.pack('<3I',a,b,1+relations.index(rel) if rel in relations else 0))
    require(len(vertices)<=100000)
    request=struct.pack('<6I40x',0x4d570003,31,0,len(vertices),len(edges),int(reverse))
    raw=execute(request+encoded,binary)
    require(len(raw)==4*(1+len(vertices)))
    limited,*parents=struct.unpack('<%dI'%(len(vertices)+1),raw)
    paths={start:[]}
    for name,i in vertices.items():
        if not parents[i]:continue
        path=[]
        while i:
            require(0<parents[i]<=len(edges) and len(path)<12)
            edge=edges[parents[i]-1]
            path.append(edge['id'])
            i=vertices[edge['dst' if reverse else 'src']]
        paths[name]=path[::-1]
    return paths,bool(limited)

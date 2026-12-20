# SPDX-License-Identifier: Apache-2.0
"""Local administration for the native midWarden engineering pilot."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import time
from urllib.parse import urlsplit
from datetime import datetime, timezone
from contextlib import contextmanager

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, Response
from authlib.integrations.flask_client import OAuth

ROOT = Path(__file__).resolve().parents[1]
STATE = Path(os.environ["MW_STATE"]).resolve()
cfg = json.loads((STATE/"config.json").read_text())
base = cfg["url"].rstrip("/")
url = urlsplit(base)
oidc = cfg.get("oidc")
if url.path or url.query or url.fragment or url.username:
    raise ValueError("Set url to an origin without a path")
if oidc is not None:
    if not (oidc and url.scheme == "https" and oidc["issuer"].startswith("https://")
            and oidc["client_id"] and oidc["client_secret"] and "openid" in oidc.get("scope","openid profile").split()
            and oidc["admins"] and isinstance(oidc["admins"],list)
            and isinstance(oidc["viewers"],list)):
        raise ValueError("Incomplete OIDC settings")
elif base != "http://127.0.0.1:8787":
    raise ValueError("Local authentication is loopback only")
app = Flask(__name__)
app.config.update(SECRET_KEY=cfg["session_key"], SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=bool(oidc), SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_NAME="mw_admin", MAX_CONTENT_LENGTH=8192, TRUSTED_HOSTS=[url.hostname],
    PERMANENT_SESSION_LIFETIME=1800)
if oidc:
    provider = OAuth(app).register("identity",
        server_metadata_url=oidc["issuer"].rstrip("/")+"/.well-known/openid-configuration",
        client_id=oidc["client_id"],client_secret=oidc["client_secret"],
        client_kwargs={"scope":oidc.get("scope","openid profile"),"code_challenge_method":"S256"})

@contextmanager
def db():
    c = sqlite3.connect(STATE/"admin.sqlite",timeout=5)
    c.row_factory = sqlite3.Row
    try:
        with c:
            yield c
    finally:
        c.close()

with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, stamp TEXT, actor TEXT,
        duration REAL, result TEXT, reviewed TEXT);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, stamp TEXT, actor TEXT,
        action TEXT, ref TEXT, request_id TEXT);
    CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, actor TEXT, role TEXT, expires REAL);
    CREATE TABLE IF NOT EXISTS failures(stamp REAL);
    """)

def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def write(c,action,ref=""):
    event=dict(stamp=stamp(),actor=g.actor,action=action,ref=str(ref),request_id=g.request_id)
    c.execute("INSERT INTO audit(stamp,actor,action,ref,request_id) VALUES(?,?,?,?,?)",tuple(event.values()))
    print(json.dumps(event),flush=True)

def log(action,ref=""):
    with db() as c:
        write(c,action,ref)

def equal(a,b):
    return bool(a and b and secrets.compare_digest(a.encode(),b.encode()))

@app.before_request
def gate():
    g.request_id=secrets.token_hex(12)
    g.started=time.monotonic()
    g.role,g.actor="anonymous","anonymous"
    if request.host.lower()!=url.netloc.lower():
        abort(400)
    if request.method=="POST":
        if not equal(session.get("csrf"),request.form.get("csrf")) or request.headers.get("Origin",base)!=base:
            abort(403)
    if request.endpoint in ("static","health","ready","login","callback"):
        return
    if request.endpoint in ("metrics","feed"):
        if equal(request.headers.get("Authorization"),"Bearer "+cfg["monitor_token"]):
            g.actor,g.role="monitor","viewer"
            return
        abort(401)
    with db() as c:
        row=c.execute("SELECT actor,role FROM sessions WHERE id=? AND expires>?",
            (session.get("id",""),time.time())).fetchone()
    if not row:
        if request.method!="GET" or request.path.startswith("/api/"):
            abort(401)
        return redirect("/login")
    g.actor,g.role=row
    if request.method=="POST" and request.endpoint!="logout" and g.role!="admin":
        log("forbidden")
        abort(403)

@app.after_request
def secure(response):
    response.headers.update({"Content-Security-Policy":"default-src 'none'; img-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        "Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"same-origin",
        "X-Frame-Options":"DENY","X-Request-ID":g.get("request_id","")})
    if oidc:
        response.headers["Strict-Transport-Security"]="max-age=31536000"
    if request.endpoint not in ("static","health","ready","metrics") or response.status_code>=400:
        print(json.dumps(dict(stamp=stamp(),request_id=g.get("request_id"),route=request.endpoint,
            status=response.status_code,method=request.method,actor=g.get("actor"),
            ms=round(1000*(time.monotonic()-g.get("started",time.monotonic())),2))),flush=True)
    return response

def authenticate(actor,role):
    g.actor=actor
    sid=secrets.token_urlsafe(32)
    with db() as c:
        c.execute("DELETE FROM sessions WHERE expires<=? OR id=?",(time.time(),session.get("id","")))
        c.execute("INSERT INTO sessions VALUES (?,?,?,?)",(sid,actor,role,time.time()+1800))
        write(c,"login",role)
    session.clear()
    session.update(id=sid,csrf=secrets.token_urlsafe())
    return redirect("/")

@app.route("/login",methods=["GET","POST"])
def login():
    if oidc:
        if request.method!="GET":
            abort(405)
        return provider.authorize_redirect(base+"/callback")
    session.setdefault("csrf",secrets.token_urlsafe())
    if request.method=="POST":
        with db() as c:
            c.execute("DELETE FROM failures WHERE stamp<?",(time.time()-60,))
            if c.execute("SELECT count(*) FROM failures").fetchone()[0]>=8:
                abort(429)
            good=equal(cfg["local_token"],request.form.get("token"))
            if not good:
                c.execute("INSERT INTO failures VALUES(?)",(time.time(),))
                write(c,"login_failed")
        if good:
            return authenticate("local-admin","admin")
    return render_template("login.html",error=request.method=="POST"), (401 if request.method=="POST" else 200)

def role_for(claims):
    groups=claims.get(oidc.get("claim","groups"),[])
    if claims.get("iss")!=oidc["issuer"] or not claims.get("sub") or not isinstance(groups,list):
        return None
    if any(x in groups for x in oidc["admins"]):
        return "admin"
    if any(x in groups for x in oidc["viewers"]):
        return "viewer"

@app.get("/callback")
def callback():
    if not oidc:
        abort(404)
    try:
        token=provider.authorize_access_token()
        if not token.get("id_token"):
            raise ValueError("Missing ID token")
        claims=token["userinfo"]
        role=role_for(claims)
    except Exception:
        log("oidc_failed")
        abort(401)
    if not role:
        log("oidc_denied")
        abort(403)
    return authenticate("sso-"+hashlib.sha256((claims["iss"]+"|"+claims["sub"]).encode()).hexdigest()[:20],role)

@app.post("/logout")
def logout():
    with db() as c:
        c.execute("DELETE FROM sessions WHERE id=?",(session["id"],))
        write(c,"logout")
    session.clear()
    return "Signed out of midWarden. Close this tab to finish." if oidc else redirect("/login")

def verify():
    cmd=[sys.executable,"-IB",str(ROOT/"webadmin"/"verify.py")]
    return json.loads(subprocess.run(cmd,env={"LANG":"C"},cwd="/",capture_output=True,
        check=True,timeout=30).stdout)

@app.get("/healthz")
def health():
    return {"status":"up"}

@app.get("/readyz")
def ready():
    try:
        with db() as c:
            c.execute("SELECT id FROM runs LIMIT 1")
        if hashlib.sha256((ROOT/"midwarden").read_bytes()).hexdigest()!=cfg["worker_sha256"]:
            raise ValueError()
        if not os.access(ROOT/"midwarden",os.X_OK):
            raise ValueError()
    except (OSError,sqlite3.Error,ValueError):
        return {"status":"unavailable"},503
    return {"status":"ready"}

@app.post("/run")
def run():
    try:
        if isinstance(ready(),tuple):
            raise ValueError()
        data=verify()
    except (OSError,subprocess.SubprocessError,ValueError):
        log("worker_failed")
        abort(503)
    with db() as c:
        n=c.execute("INSERT INTO runs(stamp,actor,duration,result) VALUES (?,?,?,?)",
            (stamp(),g.actor,data["duration_ms"],json.dumps(data["rows"]))).lastrowid
        write(c,"run",n)
    return redirect("/?run="+str(n),303)

@app.post("/review/<int:n>")
def review(n):
    with db() as c:
        if not c.execute("UPDATE runs SET reviewed=? WHERE id=? AND reviewed IS NULL",
                         (g.actor,n)).rowcount:
            abort(409)
        write(c,"reviewed",n)
    return redirect("/?run="+str(n),303)

@app.get("/")
def index():
    n=request.args.get("run",type=int)
    with db() as c:
        recent=c.execute("SELECT id,stamp,duration,reviewed FROM runs ORDER BY id DESC LIMIT 12").fetchall()
        selected=c.execute("SELECT * FROM runs WHERE id=?",(n if n else recent[0][0] if recent else 0,)).fetchone()
        events=c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 15").fetchall()
        stats=c.execute("SELECT COUNT(*),COUNT(*)-COUNT(reviewed),AVG(duration) FROM runs").fetchone()
        errors=c.execute("SELECT COUNT(*) FROM audit WHERE action='worker_failed'").fetchone()[0]
    if n and not selected:
        abort(404)
    return render_template("index.html",recent=recent,selected=selected,events=events,stats=stats,
        rows=json.loads(selected["result"]) if selected else [],errors=errors,
        worker=cfg["worker_sha256"][:12],sso=bool(oidc),healthy=not isinstance(ready(),tuple))

@app.get("/api/runs/<int:n>")
def export(n):
    with db() as c:
        row=c.execute("SELECT * FROM runs WHERE id=?",(n,)).fetchone()
        if not row:
            abort(404)
        write(c,"export",n)
    data=dict(row)
    data.update(result=json.loads(row["result"]),synthetic=True,worker_sha256=cfg["worker_sha256"])
    return jsonify(data),200,{"Content-Disposition":f'attachment; filename="midwarden-{n}.json"'}

@app.get("/api/v1/events")
def feed():
    after=request.args.get("after","0")
    if not after.isascii() or not after.isdigit() or len(after)>18:
        abort(400)
    with db() as c:
        rows=c.execute("SELECT id,stamp,action,ref,request_id FROM audit WHERE id>? ORDER BY id LIMIT 100",
            (int(after),)).fetchall()
    return jsonify({"events":[dict(i) for i in rows],"next":rows[-1]["id"] if rows else int(after)})

@app.get("/metrics")
def metrics():
    with db() as c:
        n,total,pending=c.execute("SELECT count(*),coalesce(sum(duration),0),count(*)-count(reviewed) FROM runs").fetchone()
        counts=dict(c.execute("SELECT action,count(*) FROM audit GROUP BY action"))
        results=c.execute("SELECT json_extract(value,'$.verdict'),count(*) FROM runs,json_each(runs.result) GROUP BY 1").fetchall()
    lines=[]
    for key,value in [("runs_total",n),("worker_seconds_total",total/1000),
            ("unreviewed_runs",pending),("worker_failures_total",counts.get("worker_failed",0)),
            ("login_failures_total",sum(counts.get(x,0) for x in ("login_failed","oidc_failed","oidc_denied")))]:
        lines.extend([f"# TYPE midwarden_{key} "+("counter" if key.endswith("_total") else "gauge"),
                      f"midwarden_{key} {value}"])
    lines.append("# TYPE midwarden_synthetic_cases_total counter")
    lines.extend(f'midwarden_synthetic_cases_total{{verdict="{v}"}} {k}' for v,k in results)
    return Response("\n".join(lines)+"\n",content_type="text/plain; version=0.0.4; charset=utf-8")

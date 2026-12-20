# SPDX-License-Identifier: Apache-2.0
"""Run inside a staged installation. All state and OIDC keys are disposable."""
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch, MagicMock
from urllib.parse import urlsplit,parse_qs
from joserfc.jwk import RSAKey
from joserfc import jwt
import forward

ROOT=Path(__file__).resolve().parents[1]
LOCAL="http://127.0.0.1:8787"
EXTERNAL="https://admin.example.org"
ISSUER="https://identity.example.org"
def csrf(resp):
    return re.search('name="csrf" value="([^"]+)"',resp.text)[1]

class TestAdmin(unittest.TestCase):
    def setup_app(self,external=False):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state=Path(temp.name)
        self.base=EXTERNAL if external else LOCAL
        self.conf=dict(url=self.base,local_token=secrets.token_urlsafe(),monitor_token=secrets.token_urlsafe(),
            session_key=secrets.token_urlsafe(),worker_sha256=hashlib.sha256((ROOT/"midwarden").read_bytes()).hexdigest())
        if external:
            self.conf["oidc"]=dict(issuer=ISSUER,client_id="admin",client_secret=secrets.token_urlsafe(),
                                  admins=["ops"],viewers=["audit"])
        (self.state/"config.json").write_text(json.dumps(self.conf))
        os.environ["MW_STATE"]=str(self.state)
        import app
        self.mod=importlib.reload(app)
        self.client=self.mod.app.test_client()
    def get(self,path,**kw):
        return self.client.get(path,base_url=self.base,**kw)
    def post(self,path,**data):
        return self.client.post(path,base_url=self.base,data=data)
    def test_local(self):
        self.setup_app()
        self.assertEqual(self.get("/").status_code,302)
        self.assertEqual(self.get("/readyz").status_code,200)
        self.assertEqual(self.get("/metrics").status_code,401)
        self.assertEqual(self.get("/api/v1/events").status_code,401)
        form=csrf(self.get("/login"))
        self.assertEqual(self.post("/login",csrf=form,token="wrong").status_code,401)
        self.assertEqual(self.post("/login",csrf=form,token=self.conf["local_token"]).status_code,302)
        key=csrf(self.get("/"))
        self.assertEqual(self.post("/run",csrf=form).status_code,403)
        self.assertEqual(self.post("/run",csrf=key).status_code,303)
        report=self.get("/api/runs/1").json
        self.assertEqual(len(report["result"]),8)
        self.assertEqual(report["result"][1]["verdict"],"path_only")
        self.assertEqual(self.post("/review/1",csrf=key).status_code,303)
        self.assertEqual(self.post("/review/1",csrf=key).status_code,409)
        head={"Authorization":"Bearer "+self.conf["monitor_token"]}
        self.assertIn("midwarden_runs_total 1",self.get("/metrics",headers=head).text)
        feed=self.get("/api/v1/events",headers=head).json
        self.assertEqual(feed["events"][-1]["action"],"reviewed")
        self.assertEqual(self.get("/api/v1/events?after="+str(feed["next"]),headers=head).json["events"],[])
        self.assertEqual(self.post("/logout",csrf=key).status_code,302)
        self.assertEqual(self.get("/api/runs/1").status_code,401)
        self.mod.cfg["worker_sha256"]="incorrect"
        self.assertEqual(self.get("/readyz").status_code,503)
        (self.state/"webhook.json").write_text(json.dumps({"url":"https://example.org/monitor","token":"test"}))
        response=MagicMock()
        response.__enter__.return_value.status_code=503
        with patch("requests.Session.post",return_value=response):
            self.assertRaises(RuntimeError,forward.forward,self.state)
            self.assertFalse((self.state/"forward.cursor").exists())
            response.__enter__.return_value.status_code=200
            self.assertGreater(forward.forward(self.state),0)
            self.assertEqual(forward.forward(self.state),0)
    def test_oidc(self):
        self.setup_app(True)
        key=RSAKey.generate_key(2048,parameters={"kid":"lab"})
        provider=self.mod.provider
        provider.server_metadata.update(issuer=ISSUER,authorization_endpoint=ISSUER+"/authorize",
            token_endpoint=ISSUER+"/token",jwks={"keys":[key.as_dict(private=False)]},
            id_token_signing_alg_values_supported=["RS256"],_loaded_at=time.time())
        self.assertEqual(self.get("/callback?state=invalid&code=x").status_code,401)
        for groups,bad,expected in [([],False,403),(["ops"],True,401),(["audit"],False,302),(["ops"],False,302)]:
            first=self.get("/login")
            q=parse_qs(urlsplit(first.location).query)
            self.assertEqual(q["code_challenge_method"],["S256"])
            nonce=q["nonce"][0]
            claims=dict(sub="synthetic",iss=ISSUER,aud="admin",nonce="wrong" if bad else nonce,
                        exp=int(time.time())+90,iat=int(time.time()),groups=groups)
            token=jwt.encode({"alg":"RS256","kid":"lab"},claims,key)
            with patch.object(provider,"fetch_access_token",return_value={"id_token":token,"access_token":"lab"}):
                r=self.get("/callback?code=x&state="+q["state"][0])
            self.assertEqual(r.status_code,expected)
            if expected==302:
                form=csrf(self.get("/"))
                self.assertEqual(self.post("/run",csrf=form).status_code,303 if groups==["ops"] else 403)
                self.assertEqual(self.post("/review/1",csrf=form).status_code,303 if groups==["ops"] else 403)
                self.assertEqual(self.post("/logout",csrf=form).status_code,200)

if __name__=="__main__":
    unittest.main()

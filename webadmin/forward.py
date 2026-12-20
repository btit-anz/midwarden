# SPDX-License-Identifier: Apache-2.0
"""Independent, opt-in at-least-once audit exporter. Run from a timer."""
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import time
from urllib.parse import urlsplit
import requests

def forward(state):
    dest=json.loads((state/"webhook.json").read_text())
    url=urlsplit(dest["url"])
    if url.scheme!="https" or not url.hostname or url.username or url.query or url.fragment or not dest["token"]:
        raise ValueError("Expected HTTPS webhook URL and bearer token")
    with (state/"forward.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        cursor=state/"forward.cursor"
        last=int(cursor.read_text()) if cursor.exists() else 0
        db=sqlite3.connect((state/"admin.sqlite").as_uri()+"?mode=ro",uri=True)
        db.row_factory=sqlite3.Row
        try:
            rows=db.execute("SELECT id,stamp,action,ref,request_id FROM audit WHERE id>? ORDER BY id LIMIT 100",(last,)).fetchall()
        finally:
            db.close()
        with requests.Session() as client:
            client.trust_env=False
            for row in rows:
                headers={"Authorization":"Bearer "+dest["token"],"Idempotency-Key":row["request_id"]}
                with client.post(dest["url"],headers=headers,json=dict(row),allow_redirects=False,
                                 timeout=(3,6),stream=True) as result:
                    if not 200<=result.status_code<300:
                        raise RuntimeError("Webhook delivery rejected")
                tmp=cursor.with_suffix(".tmp")
                tmp.write_text(str(row["id"]))
                tmp.replace(cursor)
        return len(rows)

if __name__=="__main__":
    os.umask(0o077)
    try:
        print(json.dumps({"sent":forward(Path(os.environ["MW_STATE"]).resolve()),"time":time.time()}))
    except Exception as exc:
        print(json.dumps({"delivery_error":type(exc).__name__,"time":time.time()}))
        raise SystemExit(1)

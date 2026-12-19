# SPDX-License-Identifier: Apache-2.0
"""Synthetic target SDK. This module has no external address, bank or network."""
import base64
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile


def canonical(value):
    # This fixture accepts only ASCII schema keys, opaque ASCII ids and integers.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def openssl(*args, checked=True):
    return subprocess.run(["openssl", *args], stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=10, check=checked)


def generate(folder, name):
    key = Path(folder, name + ".key")
    openssl("genpkey", "-algorithm", "Ed25519", "-out", key)
    return key, openssl("pkey", "-in", key, "-pubout").stdout


def sign(key, data):
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp, "message")
        src.write_bytes(data)
        result = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", src)
        return base64.b64encode(result.stdout).decode()


def verifies(public, data, signature):
    with tempfile.TemporaryDirectory() as tmp:
        src, key, sig = (Path(tmp, part) for part in ("message", "public", "signature"))
        src.write_bytes(data)
        key.write_bytes(public)
        sig.write_bytes(base64.b64decode(signature, validate=True))
        r = openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", key,
                    "-in", src, "-sigfile", sig, checked=False)
        return r.returncode == 0


def scope(h):
    return {key: h[i] for i, key in ((2,"site"), (3,"case"), (4,"target"), (5,"operation"),
            (6,"revision"), (7,"principal"), (9,"grant"), (10,"action"), (11,"configuration"),
            (12,"execution"), (18,"domain"), (20,"resource"), (21,"amount_minor"),
            (22,"currency"), (24,"attempt"), (25,"policy"), (27,"trust"))}


def post(database, key, h, interrupt=False):
    fields = scope(h)
    con = sqlite3.connect(database)
    try:
        con.execute("PRAGMA synchronous=FULL")
        con.executescript("""
        CREATE TABLE IF NOT EXISTS ledger(domain INTEGER, op INTEGER, payload BLOB NOT NULL,
          PRIMARY KEY(domain,op));
        CREATE TABLE IF NOT EXISTS receipts(domain INTEGER, op INTEGER, envelope BLOB NOT NULL,
          PRIMARY KEY(domain,op));
        """)
        with con:
            con.execute("BEGIN IMMEDIATE")
            ids = (h[18], h[5])
            prior = con.execute("SELECT payload FROM ledger WHERE domain=? AND op=?", ids).fetchone()
            if prior is not None:
                if prior[0] != canonical(fields):
                    raise ValueError("Operation id is bound to another revision or request")
                return json.loads(con.execute("SELECT envelope FROM receipts WHERE domain=? AND op=?",
                                              ids).fetchone()[0])
            con.execute("INSERT INTO ledger VALUES(?,?,?)", (*ids, canonical(fields)))
            if interrupt:
                raise InterruptedError("Fail before receipt")
            payload = dict(fields, result="committed", issuer="payments-lab", parent=h[24])
            sig = sign(key, b"mw.receipt.1\0" + canonical(payload))
            envelope = {"payload": payload, "signature": sig}
            con.execute("INSERT INTO receipts VALUES(?,?,?)", (*ids, canonical(envelope)))
        return envelope
    finally:
        con.close()


def valid_receipt(envelope, h, public):
    payload = envelope["payload"]
    expected = dict(scope(h), result="committed", issuer="payments-lab", parent=h[24])
    return canonical(payload) == canonical(expected) and verifies(
        public, b"mw.receipt.1\0" + canonical(payload), envelope["signature"])


def checkpoint(records, key):
    chain = []
    head = "0" * 64
    for sequence, record in enumerate(records, start=1):
        head = digest(b"mw.journal.1\0" + canonical([sequence, head, record]))
        chain.append(head)
    root = {"count": len(chain), "head": head}
    return {"root": root, "signature": sign(key, b"mw.checkpoint.1\0" + canonical(root))}


def check_journal(records, anchor, public):
    if not verifies(public, b"mw.checkpoint.1\0" + canonical(anchor["root"]), anchor["signature"]):
        return False
    head = "0" * 64
    for sequence, record in enumerate(records, start=1):
        head = digest(b"mw.journal.1\0" + canonical([sequence, head, record]))
    return canonical(anchor["root"]) == canonical({"count": len(records), "head": head})

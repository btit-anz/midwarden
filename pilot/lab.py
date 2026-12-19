"""Disposable service drivers. These are test operators, never a verifier plugin."""
import base64
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time
import uuid

MP = 18081
BAO = 18200
SHARED = "shared/settlement"
DIGEST = "5c89a3f9548bcde54f33f2c55b7eb378814d100c63a7ce8f332ba9330f9ec04a"


def require(value, message):
    if not value:
        raise RuntimeError(message)


def isolated():
    require(os.name == "posix" and os.getuid() == 0, "Use the unprivileged namespace launcher")
    mapping = Path("/proc/self/uid_map").read_text().strip().split()
    require(len(mapping) == 3 and mapping[0] == "0" and int(mapping[1]) > 0 and mapping[2] == "1",
            "Expected a single unprivileged UID mapping")
    require(socket.if_nameindex() == [(1, "lo")], "Unexpected network interface")
    for port in (MP, BAO):
        with socket.socket() as s:
            s.bind(("127.0.0.1", port))


def request(port, verb, path, payload=None, headers=None):
    require(port in (MP, BAO) and path.startswith("/") and "//" not in path, "Invalid fixture endpoint")
    sock = http.client.HTTPConnection("127.0.0.1", port, timeout=12)
    try:
        sock.request(verb, path, None if payload is None else json.dumps(payload).encode(),
                     {"Accept": "application/json", "Content-Type": "application/json", **(headers or {})})
        response = sock.getresponse()
        data = response.read(2**20)
        try:
            doc = json.loads(data) if data else {}
        except ValueError:
            doc = {}
        return response.status, doc
    finally:
        sock.close()


def cleanup(child):
    child.terminate()
    try:
        child.wait(18)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


@contextlib.contextmanager
def services(tools):
    isolated()
    tools = Path(tools).resolve(strict=True)
    require(hashlib.sha256((tools / "bao").read_bytes()).hexdigest() == DIGEST, "Unexpected vault binary")
    with tempfile.TemporaryDirectory(prefix="mw-") as tmp, contextlib.ExitStack() as stack:
        root = secrets.token_hex(24)
        clean = dict(PATH="/usr/bin:/bin", HOME=tmp, LANG="C.UTF-8", TMPDIR=tmp)
        mp = Path(tmp, "mp")
        mp.mkdir()
        java = tools / "jre/bin/java"
        jar = tools / "midpoint-4.8.16/lib/midpoint.jar"
        require(hashlib.sha256(jar.read_bytes()).hexdigest()=="3be902c22aa85c6b77236311e9235068cc9847215ec89312f63cd4359260049f",
                "Unexpected midPoint JAR")
        require(hashlib.sha256(java.read_bytes()).hexdigest()=="c561f8faf179d99738edff775993c5363f9d5166778831fef7d362c7936dd70f",
                "Unexpected Java launcher")
        log = Path(tmp, "boot.txt")
        with log.open("wb") as private_log:
            server = subprocess.Popen([java, "-Xms256m", "-Xmx1536m", "-XX:ActiveProcessorCount=3",
                                       "-Dmidpoint.home=" + str(mp), "-Djava.io.tmpdir=" + tmp,
                                       "-Dserver.address=127.0.0.1", "-Dserver.port=" + str(MP),
                                       "-jar", jar], cwd=tmp, env=clean, stdin=subprocess.DEVNULL,
                                      stdout=private_log, stderr=subprocess.STDOUT)
            stack.callback(cleanup, server)
            vault = subprocess.Popen([tools / "bao", "server", "-dev", "-dev-no-store-token",
                                      "-dev-listen-address=127.0.0.1:" + str(BAO)],
                                      env=dict(clean, BAO_DEV_ROOT_TOKEN_ID=root, GOMAXPROCS="2"),
                                      cwd=tmp, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(cleanup, vault)
            password = None
            for _ in range(180):
                if server.poll() is not None or vault.poll() is not None:
                    # Output diagnostic classes only. Never echo a startup line with credentials.
                    types = re.findall(r'[A-Za-z.]+(?:Exception|Error)', log.read_text(errors="ignore"))
                    raise RuntimeError(("start", server.poll(), vault.poll(), sorted(set(types))[-10:]))
                time.sleep(1)
                if password is None:
                    lines = log.read_text(errors="ignore")
                    if (mp / "log/midpoint.log").is_file():
                        lines += (mp / "log/midpoint.log").read_text(errors="ignore")
                    found = re.search(r'Administrator initial password[^"\n]*"([^"\n]+)"', lines)
                    if found:
                        password = found[1]
                if password:
                    try:
                        iga = Governance(password)
                        if iga.online():
                            break
                    except (OSError, http.client.HTTPException):
                        pass
            else:
                raise RuntimeError(("midPoint startup timeout", bool(password)))
            access = Vault(root)
            access.initialise()
            yield iga, access


class Governance:
    def __init__(self, password):
        self.auth = {"Authorization": "Basic " + base64.b64encode(
            ("administrator:" + password).encode()).decode()}

    def online(self):
        status, _ = request(MP, "GET", "/midpoint/ws/rest/roles?maxSize=1", headers=self.auth)
        return status == 200

    def call(self, verb, endpoint, payload=None):
        code, doc = request(MP, verb, "/midpoint/ws/rest/" + endpoint, payload, self.auth)
        if code not in (200,201,204):
            text=json.dumps(doc)
            failure=sorted(set(re.findall(r'[A-Za-z.]+(?:Exception|Error)', text)))
            reasons=[key for key in ("password","constraint","policy","already exists","invalid","too long",
                     "too short","required","conflict","authorization","unknown","permission","assignment",
                     "expected","not found","type definition","credentials","prohibited","unauthorized","duplicate",
                     "unique","object reference","not defined","failed to parse") if key in text.lower()]
            raise RuntimeError(("midPoint lab",verb,endpoint.split("/")[0],code,failure[:4],reasons))
        return doc

    def create(self):
        self.role, self.agent, self.job = [str(uuid.uuid4()) for _ in range(3)]
        self.assignment = {"targetRef": {"oid": self.role, "type": "RoleType"}}
        self.call("POST", "roles", {"role": {"oid": self.role, "name": "settlement-reader"}})
        for oid, label in ((self.agent, "finance-agent"), (self.job, "settlement-job")):
            self.call("POST", "services", {"service": {"oid": oid, "name": label,
                                                       "assignment": [self.assignment]}})
        require(self.present(self.agent) and self.present(self.job), "Missing initial grants")

    def snapshot(self, oid):
        item = self.call("GET", "services/" + oid)["service"]
        require(item["oid"] == oid, "Identity mismatch")
        links = item.get("assignment", [])
        links = [links] if isinstance(links, dict) else links
        found = [a for a in links if a.get("targetRef", {}).get("oid") == self.role]
        require(len(found) <= 1, "Ambiguous assignment")
        return {"present": bool(found), "version": str(item["version"]),
                "id": str(found[0].get("@id", found[0].get("id", ""))) if found else "",
                "modified": item.get("metadata", {}).get("modifyTimestamp", "")}

    def present(self, oid):
        return self.snapshot(oid)["present"]

    def modify(self, mode):
        require(mode in ("add", "delete"), "Unknown fixture change")
        require(self.present(self.agent) == (mode == "delete"), "Unexpected initial state")
        self.call("PATCH", "services/" + self.agent,
                  {"objectModification": {"itemDelta": {"modificationType": mode,
                                                         "path": "assignment", "value": self.assignment}}})
        current = self.snapshot(self.agent)
        require(current["present"] == (mode == "add") and self.present(self.job),
                "Unconfirmed midPoint change")
        return current


class Vault:
    def __init__(self, root):
        self.root = root
        self.secret = secrets.token_hex(24)
        self.clients = {}
        self.policy = 'path "' + SHARED + '" { capabilities = ["read"] }'

    def api(self, verb, endpoint, data=None, token=None, expected=(200, 204)):
        status, doc = request(BAO, verb, "/v1/" + endpoint, data,
                              {"X-Vault-Token": self.root if token is None else token} if token != "" else {})
        require(status in expected, f"OpenBao {verb} {endpoint.split('/')[0]} status {status}")
        return status, doc

    def initialise(self):
        self.api("POST", "sys/mounts/shared", {"type": "kv", "options": {"version": "1"}})
        self.api("POST", SHARED, {"sample": self.secret})
        self.api("POST", "sys/auth/userpass", {"type": "userpass"})
        for name in ("scheduler", "alternate"):
            self.grant(name)

    def grant(self, name):
        self.clients[name] = secrets.token_hex(20)
        self.api("PUT", "sys/policies/acl/" + name, {"policy": self.policy})
        self.api("POST", "auth/userpass/users/" + name,
                 {"password": self.clients[name], "token_policies": [name], "token_ttl": "5m",
                  "token_max_ttl": "5m"})

    def issue(self, name, denied=False):
        code, doc = self.api("POST", "auth/userpass/login/" + name,
                             {"password": self.clients[name]}, token="",
                             expected=(400, 403) if denied else (200,))
        if denied:
            reason = " ".join(doc.get("errors", [])).lower()
            require("invalid username or password" in reason or "invalid credentials" in reason,
                    "Inconclusive login rejection")
            # A generic login failure alone is insufficient. Corroborate on the authority.
            self.api("GET", "auth/userpass/users/" + name, expected=(404,))
            return code
        require(name in doc["auth"]["policies"], "Grant binding missing")
        return doc["auth"]["client_token"], doc["auth"]["lease_duration"]

    def read(self, token, denied=False):
        status, doc = self.api("GET", SHARED, token=token, expected=(403,) if denied else (200,))
        if denied:
            require("permission denied" in " ".join(doc.get("errors", [])).lower(),
                    "Denied without policy explanation")
        else:
            require(doc["data"] == {"sample": self.secret}, "Contents changed")
        return status

    def withdraw(self, name):
        # Keep the object and both other policies intact. Retire only the pilot
        # principal's login and its policy. The token itself is not revoked.
        require(name.startswith("agent-"), "Not the disposable primary principal")
        self.api("PUT", "sys/policies/acl/" + name, {"policy": 'path "' + SHARED + '" { capabilities = ["deny"] }'})
        self.api("DELETE", "auth/userpass/users/" + name)

    def ttl(self, token):
        _, doc = self.api("GET", "auth/token/lookup-self", token=token)
        return int(doc["data"]["ttl"])

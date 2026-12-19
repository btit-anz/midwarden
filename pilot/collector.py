# SPDX-License-Identifier: Apache-2.0
"""Read-only laboratory connectors. The parent supplies a single service identity over a pipe."""
import json
import re
import socket
import sys
from lab import BAO, MP, request, require


def sample(args):
    require(socket.if_nameindex() == [(1, "lo")], "Private namespace required")
    if args["source"] == "governance":
        oid, role = args["service"], args["role"]
        require(all(re.fullmatch(r"[0-9a-f-]{36}", key) for key in [oid,role]), "Expected fixture IDs")
        code, data = request(MP, "GET", "/midpoint/ws/rest/services/"+oid, headers=args["auth"])
        require(code == 200, f"Scoped service GET returned {code}")
        service = data["service"]
        require(service["oid"] == oid, "Scope mismatch")
        links = service.get("assignment", [])
        links = [links] if isinstance(links,dict) else links
        assignments = [str(a.get("@id", a.get("id",""))) for a in links if a.get("targetRef",{}).get("oid")==role]
        require(len(assignments) <= 1, "Ambiguous match")
        return {"source_version":str(service["version"]), "assignment_ids":assignments}
    if args["source"] == "issuer":
        name = args["name"]
        require(re.fullmatch(r"agent-[0-9]+",name), "Unexpected policy name")
        code, data = request(BAO, "GET", "/v1/sys/policies/acl/"+name, headers=args["auth"])
        require(code == 200, f"Policy read returned {code}")
        # A policy document is evidence of intent only.
        return {"policy_ref":name,"deny_present":'"deny"' in data["data"]["policy"]}
    raise ValueError("Unconfigured collector")


if __name__ == "__main__":
    print(json.dumps(sample(json.load(sys.stdin))))

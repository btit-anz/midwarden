# SPDX-License-Identifier: Apache-2.0
"""Read-only SCIM directory review and comparison of captured AuthZEN decisions."""
import argparse
import http.client
import json
import os
import ssl
import sys
from urllib.parse import urlsplit
from contract import loads, require, native, canonical

BASE = 'urn:ietf:params:scim:schemas:core:2.0:'
LIST = 'urn:ietf:params:scim:api:messages:2.0:ListResponse'
LIMIT = 100000


def https_reader(url, token):
    # The operator supplies the endpoint. No discovery links or redirects are followed.
    u = urlsplit(url)
    require(u.scheme == 'https' and u.hostname and not u.username and not u.password)
    require(not u.query and not u.fragment and '@' not in u.netloc)
    require(token and token.isascii() and token.isprintable() and not any(x.isspace() for x in token))
    context = ssl.create_default_context()

    def read(path):
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=context, timeout=12)
        try:
            conn.request('GET', u.path.rstrip('/') + path, headers={
                'Accept': 'application/scim+json', 'Authorization': 'Bearer ' + token})
            res = conn.getresponse()
            require(res.status == 200 and res.headers.get_content_type() in
                    ('application/scim+json', 'application/json'), 'invalid SCIM response')
            data = res.read(4194305)
            require(len(data) <= 4194304, 'page too large')
            return loads(data.decode('utf-8'))
        finally:
            conn.close()
    return read


def string(x):
    require(type(x) is str and 0 < len(x) <= 1024 and x.isprintable())
    return x


def pages(read, resource, fields=''):
    records = {}
    total = None
    for _ in range(1000):
        index = len(records) + 1
        url = '/' + resource
        if fields:
            url += '?startIndex=%d&count=100&attributes=%s' % (index, fields)
        d = read(url)
        require(type(d) is dict and type(d.get('schemas')) is list and LIST in d['schemas'])
        size = d.get('totalResults')
        require(type(size) is int and 0 <= size <= LIMIT and total in (None, size))
        total = size
        start = d.get('startIndex', 1)
        require(type(start) is int and start == index)
        rows = d.get('Resources', [])
        require(type(rows) is list and (rows or total == 0))
        count = d.get('itemsPerPage', len(rows))
        require(type(count) is int and count == len(rows))
        for row in rows:
            require(type(row) is dict)
            key = string(row.get('id'))
            require(key not in records, 'repeated resource')
            if fields:
                require(type(row.get('schemas')) is list and BASE + resource[:-1] in row['schemas'])
            records[key] = row
        require(len(records) <= total)
        if len(records) == total:
            return records
        require(fields, 'incomplete schema discovery')
    raise ValueError('page limit')


def proposition(value):
    require(value is None or type(value) is bool)
    return 0 if value is None else 1 if value else 2


def directory(read, evaluate):
    schemas = pages(read, 'Schemas')
    require(BASE + 'User' in schemas and BASE + 'Group' in schemas)
    users = pages(read, 'Users', 'id,active')
    groups = pages(read, 'Groups', 'id,members')
    require(users.keys().isdisjoint(groups))
    states = {k: proposition(v.get('active')) for k, v in users.items()}
    missing = []
    refs, frames = [], []
    for group, row in groups.items():
        if 'members' not in row:
            missing.append(group)
            continue
        require(type(row['members']) is list)
        seen = set()
        for member in row['members']:
            require(type(member) is dict)
            ref = string(member.get('value'))
            require(ref not in seen and len(refs) < LIMIT)
            seen.add(ref)
            resolved = ref in states and member.get('type', 'User') == 'User'
            refs.append((group, ref))
            frames.append((6, [1, states.get(ref, 0), proposition(resolved)]))
    verdicts = evaluate(frames)
    return dict(users=len(users), groups=len(groups), accounts=states, missingMemberLists=missing,
                agentIdentity='unverified', directMemberships=[
                    dict(group=group, member=ref, verdict=v)
                    for (group, ref), v in zip(refs, verdicts, strict=True)])


def authzen(policy, target, evaluate):
    # Operators supply independently collected records in trusted envelopes.
    # A decision concerns one evaluation. Require exact context, request and run.
    for event in (policy, target):
        require(type(event) is dict)
        for field in ('source', 'run', 'requestId'):
            string(event[field])
        request = event['request']
        require(type(request) is dict and set(request) in (
            {'subject', 'resource', 'action'}, {'subject', 'resource', 'action', 'context'}))
        for field in ('subject', 'resource'):
            string(request[field]['id'])
            string(request[field]['type'])
        string(request['action']['name'])
        if 'context' in request:
            require(type(request['context']) is dict)
    bound = policy['source'] != target['source'] and all(
        canonical(policy[k]) == canonical(target[k]) for k in ('run', 'requestId', 'request'))
    response = policy.get('response')
    require(response is None or type(response) is dict and 'evaluations' not in response)
    decision = response.get('decision') if response else None
    observed = target.get('allowed')
    frame = (7, [proposition(decision), proposition(observed), proposition(bound)])
    return dict(policy=decision, target=observed, correlated=bound, agreement=evaluate([frame])[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', default='.bin/mw-native')
    commands = parser.add_subparsers(dest='mode', required=True)
    commands.add_parser('scim').add_argument('base')
    commands.add_parser('authzen')
    args = parser.parse_args()

    def evaluate(batch):
        return native(batch, args.binary)

    if args.mode == 'scim':
        report = directory(https_reader(args.base, os.environ.pop('MW_SCIM_TOKEN', '')), evaluate)
    else:
        raw = sys.stdin.buffer.read(1048577)
        require(len(raw) <= 1048576)
        data = loads(raw.decode())
        report = authzen(data['policy'], data['target'], evaluate)
    print(canonical(report))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError, http.client.HTTPException, RecursionError):
        sys.exit('Review incomplete. Check source availability, record format and native worker.')

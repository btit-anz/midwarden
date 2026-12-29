# SPDX-License-Identifier: Apache-2.0
"""Replay withdrawal evidence across known routes without confirming outage cases."""
import hashlib, json


def _clone(record):
    if type(record) is not dict:
        raise ValueError('invalid withdrawal evidence')
    return dict(record)


def _route_key(event):
    route = event.get('route')
    credential = event.get('credential')
    return (route, credential)


def replay_withdrawal_evidence(events):
    """Summarize a withdrawal sequence while preserving late successes and alternates.

    Input records are untrusted. Supported states:
    - a withdrawal denial on the primary route
    - late successes after denial are retained
    - alternate routes are retained separately
    - outage confirmations are never synthesized
    """
    if type(events) is not list:
        raise ValueError('invalid withdrawal evidence')
    records = [_clone(item) for item in events]
    if not records:
        return dict(status='unknown', primary=[], late=[], alternate=[], outage=False, confirmed=False, replay_id='0' * 64)


    unique = {}
    for row in records:
        if set(row) - {'stage','outcome','reason','route','credential','at'}:
            raise ValueError('unexpected field')
        for key in ('stage','outcome','route','credential'):
            if type(row.get(key)) is not str or not row[key].strip():
                raise ValueError('missing evidence')
        if type(row.get('at')) is not int or row['at'] < 0 or type(row.get('reason','')) is not str:
            raise ValueError('invalid timestamp or reason')
        if row['stage'] not in ('target','gateway') or row['outcome'] not in ('success','denied'):
            raise ValueError('invalid observation')
        unique[json.dumps(row,sort_keys=True)] = row
    rows = [unique[k] for k in sorted(unique,key=lambda k:(unique[k]['at'], k))]
    primary = [r for r in rows if r['route']=='primary' and r['stage']=='target'
               and r['outcome']=='denied' and r.get('reason')=='withdrawn']
    outage = any(r.get('reason')=='outage' for r in rows)
    alternate = [r for r in rows if r['route']!='primary']
    late = [r for r in rows if primary and r['route']=='primary' and r['outcome']=='success'
            and r['at'] >= primary[0]['at']]
    conflict = any(r['outcome']=='success' and (not primary or r['at'] >= primary[0]['at']) for r in rows)
    confirmed = bool(primary and not outage and not conflict)
    status = 'exception' if conflict else 'supported' if confirmed else 'inconclusive'
    return dict(status=status, primary=primary, late=late, alternate=alternate, outage=outage,
                confirmed=confirmed, replay_id=hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest())

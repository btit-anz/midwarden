# SPDX-License-Identifier: Apache-2.0
"""Replay withdrawal evidence across known routes without confirming outage cases."""
import hashlib, json


def _clone(record):
    if type(record) is not dict:
        raise ValueError('invalid withdrawal evidence')
    return dict(record)



from owner_inventory import _valid, PLACEHOLDERS


def _label(x):
    if type(x) is not str or len(x)>128 or x.casefold() in PLACEHOLDERS or not _valid(x) or x.lower() in ('akia','asia'):
        raise ValueError('invalid evidence identifier')
    return x


def replay_withdrawal_evidence(events, *, evaluation_time, route='primary', credential='old'):
    """Internal evidence only. Full confirmation belongs to Evidence.recovery.

    Use a trusted evaluation_time (UTC epoch seconds), independent of events.
    Reports retain identifiers and must not be exported. Credential must be an
    opaque reference, never a secret. replay_id is linkable, not anonymising.
    """
    if type(evaluation_time) is not int or not 0 < evaluation_time < 4102444800:
        raise ValueError('invalid evaluation time')
    key = (_label(route), _label(credential))
    if type(events) is not list or len(events)>1024:
        raise ValueError('invalid event count')
    unique = {}
    for event in events:
        row = _clone(event)
        if set(row)-{'stage','outcome','reason','at','route','credential'}:
            raise ValueError('unexpected field')
        for k in ('route','credential'):
            _label(row.get(k))
        if type(row.get('at')) is not int or not 0 < row['at'] < 4102444800 or row['at'] > evaluation_time + 5:
            raise ValueError('invalid time')
        for k, allowed in [('stage',('gateway','target')), ('outcome',('denied','success'))]:
            if type(row.get(k)) is not str or row[k] not in allowed:
                raise ValueError('invalid event')
        reason = row.get('reason','')
        if type(reason) is not str or reason.lower() not in ('','outage','timeout','unavailable','withdrawn'):
            raise ValueError('invalid reason')
        if reason and row['outcome']=='success':
            raise ValueError('contradictory reason')
        row['reason'] = reason.lower()
        if not reason:
            row.pop('reason')
        unique[json.dumps(row,sort_keys=True)] = row
    rows = [unique[k] for k in sorted(unique,key=lambda k:(unique[k]['at'], k))]
    def bound(r):
        return (r['route'],r['credential']) == key
    primary = [r for r in rows if bound(r) and r['stage']=='target' and r['outcome']=='denied' and r.get('reason')=='withdrawn']
    alternate = [r for r in rows if not bound(r)]
    outage = any(r.get('reason') in ('outage','timeout','unavailable') or
                 (r['outcome']=='denied' and not r.get('reason')) for r in rows)
    post = [r for r in rows if primary and r['stage']=='target' and r['outcome']=='success' and r['at']>=primary[0]['at']]
    late = [r for r in post if bound(r)]
    status = 'exception' if post else 'inconclusive' if rows else 'unknown'
    digest = hashlib.sha256(json.dumps([key,rows],sort_keys=True).encode()).hexdigest()
    return dict(status=status,confirmed=False,primary=primary,alternate=alternate,late=late,
                outage=outage,observations=rows,replay_id=digest if rows else '0'*64)

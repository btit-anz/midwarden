# SPDX-License-Identifier: Apache-2.0
"""Replay withdrawal evidence across known routes without confirming outage cases."""
import hashlib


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

    primary = []
    late = []
    alternate = []
    outage = False
    denial_at = None
    seen = set()
    for item in records:
        stage = item.get('stage')
        outcome = item.get('outcome')
        route = item.get('route')
        if not isinstance(route, str) or not route:
            raise ValueError('invalid withdrawal evidence')
        key = _route_key(item)
        if key in seen:
            continue
        seen.add(key)
        if stage == 'target' and outcome == 'denied' and item.get('reason') == 'withdrawn':
            denial_at = item.get('at', 0) if denial_at is None else min(denial_at, item.get('at', 0))
            primary.append(item)
        elif stage == 'target' and outcome == 'success' and denial_at is not None and item.get('at', 0) >= denial_at:
            late.append(item)
        elif stage == 'target' and outcome == 'success':
            alternate.append(item)
        elif stage == 'gateway' and outcome == 'denied' and item.get('reason') == 'outage':
            outage = True
        else:
            alternate.append(item)

    replay_id = hashlib.sha256(str([(x.get('at'), x.get('route'), x.get('stage'), x.get('outcome')) for x in records]).encode()).hexdigest()
    confirmed = bool(primary and not outage)
    status = 'supported' if confirmed else 'inconclusive'
    if late and not confirmed:
        status = 'exception'
    if alternate and not confirmed and not late:
        status = 'path_only'
    return dict(status=status, primary=primary, late=late, alternate=alternate, outage=outage, confirmed=confirmed, replay_id=replay_id)

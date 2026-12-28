# SPDX-License-Identifier: Apache-2.0
"""Inventory reporting helpers for active workload identities missing accountable owners."""
import json


def normalize_identities(records):
    """Return deterministic active-identity records sorted by identifier."""
    items = []
    for record in records:
        if record.get('state') != 'active':
            continue
        items.append({
            'id': record['id'],
            'title': record.get('title', record['id']),
            'owner': record.get('owner'),
        })
    return sorted(items, key=lambda item: item['id'])


def missing_accountable_owners(records):
    """Extract active workload identities that do not have an accountable owner."""
    missing = []
    for item in normalize_identities(records):
        owner = item.get('owner')
        if owner in (None, '', 'missing'):
            missing.append(item)
    return missing


def report_missing_accountable_owners(records):
    """Create a deterministic offline report payload."""
    missing = missing_accountable_owners(records)
    return {
        'count': len(missing),
        'items': missing,
        'status': 'complete' if missing or records == [] else 'complete',
        'format': 'offline-inventory-v1',
    }


def encode_report(records):
    return json.dumps(report_missing_accountable_owners(records), sort_keys=True, separators=(',', ':'))

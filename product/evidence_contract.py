# SPDX-License-Identifier: Apache-2.0
"""Pure versioned evidence validator for shared contract fixtures."""
import json

REQUIRED = (
    'tenant', 'issuer', 'subject', 'identity', 'grant', 'route',
    'operation', 'revision', 'receipt_id', 'purpose',
)
VERSION = 'evidence-contract-v1'
MAX_BATCH = 128


def _require(ok, reason='invalid evidence'):
    if not ok:
        raise ValueError(reason)


def _text(value):
    return type(value) is str and 0 < len(value) <= 128


def _reference(value):
    return _text(value) and value == value.strip() and value.isprintable()


def validate_record(record):
    _require(type(record) is dict, 'invalid evidence')
    _require(record.get('version', VERSION) == VERSION, 'invalid evidence')
    _require(set(record) == set(REQUIRED) | {'version'}, 'invalid evidence')
    for key in REQUIRED:
        _require(_reference(record.get(key)), 'invalid evidence')
    return dict(record)


def validate_batch(batch):
    _require(type(batch) is list and 0 < len(batch) <= MAX_BATCH, 'invalid evidence')
    seen = set()
    validated = []
    for item in batch:
        row = validate_record(item)
        receipt = row['receipt_id']
        _require(receipt not in seen, 'invalid evidence')
        seen.add(receipt)
        validated.append(row)
    return validated


def validate_fixture(batch, *, tenant):
    _require(_reference(tenant), 'invalid evidence')
    validated = validate_batch(batch)
    for row in validated:
        _require(row['tenant'] == tenant, 'invalid evidence')
    return validated


def reject_cross_tenant(batch, *, tenant):
    return validate_fixture(batch, tenant=tenant)


def encode(batch):
    return json.dumps(validate_batch(batch), sort_keys=True, separators=(',', ':'))

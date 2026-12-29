# SPDX-License-Identifier: Apache-2.0
"""Pure structural evidence validator for shared contract fixtures.

Validation is structural only: a valid record is unauthenticated and does not
prove provenance, authority, or enforcement. Caller code must supply the tenant
from trusted context; it must not be taken from untrusted records. Output is internal and linkable. Supply only opaque
references, never raw credentials or personal data.
"""
import json
import re
from owner_inventory import PLACEHOLDERS, _valid as valid_id

REQUIRED = (
    'tenant', 'issuer', 'subject', 'identity', 'grant', 'route',
    'operation', 'revision', 'receipt_id', 'purpose',
)
VERSION = 'evidence-contract-v1'
MAX_BATCH = 128
_FIXED_ERROR = 'invalid evidence'
_SHA256 = re.compile(r'sha256:[0-9a-f]{64}')


def _require(ok, reason=_FIXED_ERROR):
    if not ok:
        raise ValueError(reason)


def _reference(value):
    if type(value) is not str or not 0 < len(value) <= 128:
        return False
    name = value.casefold()
    if name.startswith('sha256:'):
        return _SHA256.fullmatch(value) is not None
    if name in PLACEHOLDERS or name in ('akia','asia') or name.startswith(('token:', 'secret:', 'bearer:')):
        return False
    return valid_id(value)


def validate_record(record):
    _require(type(record) is dict, _FIXED_ERROR)
    _require(type(record.get('version')) is str and record['version'] == VERSION, _FIXED_ERROR)
    _require(set(record) == set(REQUIRED) | {'version'}, _FIXED_ERROR)
    for key in REQUIRED:
        value = record.get(key)
        _require(_reference(value), _FIXED_ERROR)
    return dict(record)


def validate_batch(batch):
    _require(type(batch) is list and 0 < len(batch) <= MAX_BATCH, _FIXED_ERROR)
    seen = set()
    validated = []
    for item in batch:
        row = validate_record(item)
        receipt = row['receipt_id']
        _require(receipt not in seen, _FIXED_ERROR)
        seen.add(receipt)
        validated.append(row)
    return validated


def validate_fixture(batch, *, tenant):
    _require(_reference(tenant), _FIXED_ERROR)
    validated = validate_batch(batch)
    for row in validated:
        _require(row['tenant'] == tenant, _FIXED_ERROR)
    return validated


def reject_cross_tenant(batch, *, tenant):
    return validate_fixture(batch, tenant=tenant)


def encode(batch, *, tenant):
    validated = validate_fixture(batch, tenant=tenant)
    return json.dumps(validated, sort_keys=True, separators=(',', ':'))


def verify_receipt(record, *, expected, seen):
    """Match one synthetic observation to an independently trusted expected record.

    Fixture helper only. It does not authenticate a receipt. A single caller must
    own and retain one plain set of consumed receipt IDs for the whole fixture
    run. IDs are unique across that run. No concurrent or durable replay claims.
    No state is consumed by an invalid observation.
    """
    _require(type(seen) is set)
    reference = validate_record(expected)
    observation = validate_record(record)
    _require(observation == reference)
    receipt = observation['receipt_id']
    _require(receipt not in seen)
    seen.add(receipt)
    return observation

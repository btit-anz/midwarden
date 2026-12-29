# SPDX-License-Identifier: Apache-2.0
"""Pure structural evidence validator for shared contract fixtures.

Validation is structural only: a valid record is unauthenticated and does not
prove provenance, authority, or enforcement. Caller code must supply the tenant
from trusted context; it must not be taken from untrusted records.
"""
import json
import re

REQUIRED = (
    'tenant', 'issuer', 'subject', 'identity', 'grant', 'route',
    'operation', 'revision', 'receipt_id', 'purpose',
)
VERSION = 'evidence-contract-v1'
MAX_BATCH = 128
PLACEHOLDERS = {'unknown', 'none', 'null', 'n/a', 'missing', '-'}
_FIXED_ERROR = 'invalid evidence'
_IDENT = re.compile(r'^[A-Za-z0-9._:-]{1,128}$')
_SHA256 = re.compile(r'^sha256:[0-9a-f]{64}$')


def _require(ok, reason=_FIXED_ERROR):
    if not ok:
        raise ValueError(reason)


def _text(value):
    return type(value) is str and 0 < len(value) <= 128


def _placeholder(value):
    return type(value) is str and value.lower() in PLACEHOLDERS


def _valid(value):
    return _text(value) and value == value.strip() and value.isprintable() and _IDENT.fullmatch(value) is not None


def _reference(value):
    return _valid(value) or _SHA256.fullmatch(value) is not None


def validate_record(record):
    _require(type(record) is dict, _FIXED_ERROR)
    _require(record.get('version', VERSION) == VERSION, _FIXED_ERROR)
    _require(set(record) == set(REQUIRED) | {'version'}, _FIXED_ERROR)
    for key in REQUIRED:
        value = record.get(key)
        _require(_reference(value) and not _placeholder(value), _FIXED_ERROR)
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
    _require(_valid(tenant) and not _placeholder(tenant), _FIXED_ERROR)
    validated = validate_batch(batch)
    for row in validated:
        _require(row['tenant'] == tenant, _FIXED_ERROR)
    return validated


def reject_cross_tenant(batch, *, tenant):
    return validate_fixture(batch, tenant=tenant)


def encode(batch, *, tenant):
    validated = validate_fixture(batch, tenant=tenant)
    return json.dumps(validated, sort_keys=True, separators=(',', ':'))

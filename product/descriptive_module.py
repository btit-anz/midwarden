# SPDX-License-Identifier: Apache-2.0
"""Correlate receipt evidence using identifier-only inputs.

The helper keeps outcomes bounded: it never exposes raw values from receipts,
and it only reports whether a durable receipt was matched.
"""
import re
from contract import ident
from owner_inventory import _valid, PLACEHOLDERS


def _reference(value):
    """Validate an opaque identifier or a sha256 digest reference."""
    ident(value)
    if value.casefold() in PLACEHOLDERS or not (
            re.fullmatch(r'sha256:[0-9a-f]{64}', value) or _valid(value)):
        raise ValueError('invalid identifier')
    return value


def describe_operation_target_evidence(operation, revision, source, route, receipt=None):
    """Return a minimal receipt match summary.

    The return value is intentionally small:
    - receipt: 'matched' only when the durable receipt matches the operation tuple
    - outcome: one of matched, missing, or mismatched
    - verified: always False; callers must verify provenance elsewhere
    """
    fields = dict(operation=_reference(operation), revision=_reference(revision),
                  source=_reference(source), route=_reference(route))
    result = dict(fields, receipt='missing', verified=False, outcome='missing')
    if type(receipt) is not dict:
        return result
    try:
        if any(_reference(receipt.get(key)) != value for key, value in fields.items()):
            result['outcome'] = 'mismatched'
            return result
        durable = _reference(receipt.get('durableReceipt'))
    except ValueError:
        return result
    result['receipt'] = 'matched'
    result['outcome'] = 'matched' if durable != 'unknown' else 'missing'
    return result
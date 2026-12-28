# SPDX-License-Identifier: Apache-2.0
"""Small helpers for describing operation-level target evidence.

The module only joins already-captured fields and never infers effects from
responses. Missing or mismatched receipt data is reported as unknown.
"""
from contract import require


def _text(value):
    return value if type(value) is str and value else None


def describe_operation_target_evidence(operation, revision, source, route, receipt=None):
    """Return a bounded evidence description.

    All inputs are treated as data. If a durable receipt is absent or does not
    match the joined operation, revision, source and route, the receipt field is
    set to 'unknown'.
    """
    require(type(operation) is str and operation)
    require(type(revision) is str and revision)
    require(type(source) is str and source)
    require(type(route) is str and route)

    joined = dict(operation=operation, revision=revision, source=source, route=route)
    if type(receipt) is dict:
        receipt_fields = {k: _text(receipt.get(k)) for k in ('operation', 'revision', 'source', 'route', 'durableReceipt')}
        if all(receipt_fields[k] == joined[k] for k in ('operation', 'revision', 'source', 'route')) and receipt_fields['durableReceipt']:
            joined['receipt'] = receipt_fields['durableReceipt']
        else:
            joined['receipt'] = 'unknown'
    else:
        joined['receipt'] = 'unknown'
    return joined

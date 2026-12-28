# SPDX-License-Identifier: Apache-2.0
"""Correlate identifiers only. Callers must authenticate target evidence independently."""
from contract import ident


def describe_operation_target_evidence(operation, revision, source, route, receipt=None):
    """A matching reference is unverified and cannot establish an outcome.

    Supply opaque identifiers only. The literal unknown is reserved for missing
    evidence. The caller must verify provenance against operator trust settings.
    """
    fields = dict(operation=ident(operation), revision=ident(revision),
                  source=ident(source), route=ident(route))
    result = dict(fields, receipt='unknown', verified=False, status='unknown')
    if type(receipt) is not dict:
        return result
    try:
        if any(ident(receipt.get(key)) != value for key, value in fields.items()):
            return result
        ref = ident(receipt.get('durableReceipt'))
    except ValueError:
        return result
    if ref != 'unknown':
        result.update(receipt=ref, status='unverified')
    return result

# SPDX-License-Identifier: Apache-2.0
"""Correlate identifiers only. Callers must authenticate target evidence independently."""
import re
from contract import ident
from owner_inventory import _valid, PLACEHOLDERS


def _reference(value):
    """Reject inventory placeholders in any case, credential shapes and invalid identifiers.

    Opaque references follow inventory rules. Explicit sha256: hex digests
    are also supported. Missing join fields raise a fixed ValueError.
    """
    ident(value)
    if value.casefold() in PLACEHOLDERS or not (
            re.fullmatch(r'sha256:[0-9a-f]{64}', value) or _valid(value)):
        raise ValueError('invalid identifier')
    return value


def describe_operation_target_evidence(operation, revision, source, route, receipt=None):
    """A matching reference is unverified and cannot establish an outcome.

    Supply opaque identifiers only. The literal unknown is reserved for missing
    evidence. The caller must verify provenance against operator trust settings.
    """
    fields = dict(operation=_reference(operation), revision=_reference(revision),
                  source=_reference(source), route=_reference(route))
    result = dict(fields, receipt='unknown', verified=False, status='unknown')
    if type(receipt) is not dict:
        return result
    try:
        if any(_reference(receipt.get(key)) != value for key, value in fields.items()):
            return result
        ref = _reference(receipt.get('durableReceipt'))
    except ValueError:
        return result
    if ref != 'unknown':
        result.update(receipt=ref, status='unverified')
    return result

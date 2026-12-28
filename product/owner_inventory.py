# SPDX-License-Identifier: Apache-2.0
"""Offline owner-field presence only, never proof of accountable ownership.

Use evidence-v4 Evidence.report for person resolution, lifecycle, eligibility,
expiry and conflict reconciliation. This report takes a trusted caller's explicit
scope and freshness attestations, not assertions from individual records.
Only active, disabled and retired states are known. A stale flag overrides
source freshness. Counts are record counts except conflicts (distinct IDs)
and count (unique active IDs with absent or unusable owner fields).
No owner or display label is exported. Identifiers are metadata only.
"""
from collections import Counter
import json
import math
import re
from contract import ident

PLACEHOLDERS = frozenset(('', 'missing', 'none', 'unknown', 'n/a', 'null',
                          'unassigned', 'unset', 'not set', 'na', 'nil', '-'))
LABEL = re.compile(r"[\w .,&()'’/+-]{1,76}")
TOKEN = re.compile(r"(?i)^(?:eyj|gh[pousr]_|github_pat_|sk-|xox[a-z]-|"
                   r"(?:akia|asia)[a-z0-9]{16}$|(?:token|secret|bearer)[:_-][a-z0-9+]{16,}$|"
                   r"[a-z0-9]{32,}$)")


class InventoryError(ValueError):
    """Invalid input. Deliberately contains no field value."""


def _valid(value):
    try:
        ident(value)
    except ValueError:
        return False
    # Preserve human-readable slugs and canonical UUIDs while rejecting
    # opaque, high-entropy URL-safe strings (including 40-byte tokens).
    if re.fullmatch(r'[A-Za-z0-9_-]{40,}', value):
        fractions = [n / len(value) for n in Counter(value).values()]
        if -sum(f * math.log2(f) for f in fractions) >= 4.45:
            return False
    return not TOKEN.match(value)


def owner_field_report(records, *, scope_complete=False, source_fresh=False):
    """Return missing owner fields. Completeness describes input coverage only."""
    if (type(records) is not list or type(scope_complete) is not bool
            or type(source_fresh) is not bool):
        raise InventoryError('invalid inventory')
    counts = Counter()
    for row in records:
        if type(row) is not dict or not _valid(row.get('id')):
            raise InventoryError('invalid inventory')
        counts[row['id']] += 1
    conflicts = sorted(key for key, n in counts.items() if n > 1)
    missing = []
    unknown = stale = rejected = 0
    for row in records:
        key = row['id']
        state = row.get('state')
        known = type(state) is str and state in ('active', 'disabled', 'retired')
        unknown += int(not known)
        flags = (row.get('stale', False), row.get('_stale', False))
        stale += int(not source_fresh or any(flag is not False for flag in flags))
        title = row.get('title', '')
        bad_title = 'title' in row and (type(title) is not str or
                                       len(title) > 76 or not LABEL.fullmatch(title))
        owner = row.get('owner')
        absent = owner is None or (type(owner) is str and len(owner) <= 128
                                   and owner.strip().casefold() in PLACEHOLDERS)
        invalid = not absent and not _valid(owner)
        rejected += int(bool(bad_title or invalid or any(type(flag) is not bool for flag in flags)))
        if counts[key] == 1 and state == 'active' and (absent or invalid):
            missing.append(key)
    complete = scope_complete and source_fresh and not (
        conflicts or rejected or stale or unknown)
    return dict(format='owner-field-presence-v1', status='complete' if complete
                else 'incomplete', count=len(missing), missing=sorted(missing),
                conflicts=conflicts, rejected=rejected, unknown_state=unknown,
                stale=stale)


def encode_report(records, **coverage):
    return json.dumps(owner_field_report(records, **coverage), sort_keys=True,
                      separators=(',', ':'))

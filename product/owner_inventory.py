# SPDX-License-Identifier: Apache-2.0
"""Offline owner-field presence only, never proof of accountable ownership.

Use evidence-v4 Evidence.report for person resolution, lifecycle, eligibility,
expiry and conflict reconciliation. This report takes a trusted caller's explicit
scope and freshness attestations, not assertions from individual records.
Only active, disabled and retired states are known. A stale flag overrides
source freshness. Counts are record counts except conflicts (distinct IDs)
and count (unique active IDs with absent or unusable owner fields).
No raw identifiers, owner values or display labels are exported. Use
inventory_ref on local identifiers for reconciliation. References are stable
and linkable under one key. Provide a dedicated 32-byte locally generated
random key via reference_key, kept separate from records and reports.
Key checks reject malformed and trivially repetitive input but cannot prove
randomness. Rotation changes references. Keep reports internal. Never submit credentials. The metadata
filter is a heuristic, not a secret scanner. Its reserved shapes are token,
secret and bearer labels, AKIA/ASIA access-key IDs, GitHub gh[pousr]_ and
github_pat_, GitLab glpat-, sk-, xox-letter-, eyJ and opaque strings. Other
formats may pass and benign IDs can be refused. Complete refers only to
attested scope, freshness and local validation. It never guarantees absence
of credentials, owner validity, or authority. A reserved label followed by
any identifier delimiter is rejected except for terminal hyphen-separated
service words (lowercase letters, 1 to 12 per word). token/service is invalid.
"""
from collections import Counter
import json
import hashlib
import hmac
import math
import re
from contract import ident

PLACEHOLDERS = frozenset(('', 'missing', 'none', 'unknown', 'n/a', 'null',
                          'unassigned', 'unset', 'not set', 'na', 'nil', '-'))
LABEL = re.compile(r"[\w .,&()'’/+-]{1,76}")
# Reserved label namespaces. Only terminal lower-case service slugs made
# of short words are valid under these labels. Never exempt a path suffix.
LABELLED = re.compile(r'(?i)(?:^|[:@./+_-])(?:token|secret|bearer)(?=[:@./+_-])')
SERVICE = re.compile(r'(?:-[a-z]{1,12})+')
FIXED = re.compile(r'(?i)(?:^|[:@./+_-])(?:'
                   r'(?:akia|asia)[a-z0-9]{16}(?=$|[:@./+_-])|'
                   r'gh[pousr]_|github_pat_|glpat-|sk-|xox[a-z]-|eyj)')
TOKEN = re.compile(r"(?i)^(?:eyj|gh[pousr]_|github_pat_|glpat-|sk-|xox[a-z]-|"
                   r"(?:akia|asia)[a-z0-9]{16}$|(?:token|secret|bearer)[:_-][a-z0-9+]{16,}$|"
                   r"[a-z0-9]{32,}$)")


class InventoryError(ValueError):
    """Invalid input. Deliberately contains no field value."""


def _valid(value):
    try:
        ident(value)
    except ValueError:
        return False
    if re.search(r'(?i)(?:^|[:@./+_-])[a-z0-9]{32,}(?=$|[:@./+_-])', value):
        return False
    if FIXED.search(value):
        return False
    for match in LABELLED.finditer(value):
        # The match excludes the separator so a nested label is visited too.
        if not SERVICE.fullmatch(value[match.end():]):
            return False
    # Reject credential-shaped metadata, independently of output redaction.
    if re.fullmatch(r'(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', value):
        return True
    for part in [value] + re.split(r'[:@.]', value) + re.split(r'[:@./+]', value):
        if TOKEN.match(part):
            return False
        if len(part) >= 32:
            fractions = [n / len(part) for n in Counter(part).values()]
            entropy = -sum(f * math.log2(f) for f in fractions)
            mixed = any(c.isupper() for c in part) and any(c.islower() for c in part)
            if entropy >= 4.45 or (mixed and entropy >= 3.8):
                return False
    return True


def _require_key(reference_key):
    if type(reference_key) is not bytes or len(reference_key) != 32 or len(set(reference_key)) < 16:
        raise InventoryError('invalid inventory')


def inventory_ref(key, *, reference_key=None):
    """Domain-separated, deterministic lookup reference for a local key."""
    _require_key(reference_key)
    if not _valid(key):
        raise InventoryError('invalid inventory')
    return hmac.new(reference_key, b'midwarden:owner-field:v3:' + key.encode('ascii'), hashlib.sha256).hexdigest()


def owner_field_report(records, *, reference_key=None, scope_complete=False, source_fresh=False):
    """Return missing owner fields. Completeness describes input coverage only."""
    _require_key(reference_key)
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
    return dict(format='owner-field-presence-v3', status='complete' if complete
                else 'incomplete', count=len(missing), missing=sorted(inventory_ref(k, reference_key=reference_key) for k in missing),
                conflicts=sorted(inventory_ref(k, reference_key=reference_key) for k in conflicts), rejected=rejected, unknown_state=unknown,
                stale=stale)


def encode_report(records, **coverage):
    return json.dumps(owner_field_report(records, **coverage), sort_keys=True,
                      separators=(',', ':'))

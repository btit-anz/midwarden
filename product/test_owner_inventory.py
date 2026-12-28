# SPDX-License-Identifier: Apache-2.0
import unittest
from owner_inventory import inventory_ref, InventoryError, encode_report, owner_field_report

OK = dict(scope_complete=True, source_fresh=True)
ROW = dict(id='workload-a', state='active')


class InventoryTests(unittest.TestCase):
    def test_wire(self):
        self.assertEqual(encode_report([dict(ROW, title='Never export', other='private'),
                                        dict(ROW, id='b', owner='team'),
                                        dict(ROW, id='c', state='disabled')], **OK),
                         '{"conflicts":[],"count":1,"format":"owner-field-presence-v2",'
                         '"missing":["71be92429c8d707ef565967044b3d302231d8bce4daa228fca82839db27eb7be"],"rejected":0,"stale":0,'
                         '"status":"complete","unknown_state":0}')

    def test_placeholders(self):
        for value in [None, '', ' ', 'missing', 'none', 'unknown', 'n/a', 'null',
                      'unassigned', 'unset', 'not set', 'na', 'nil', '-']:
            for variant in ([value, ' '+value.upper()+' '] if value is not None else [None]):
                self.assertEqual(owner_field_report([dict(ROW, owner=variant)], **OK)['count'], 1)

    def test_bad_values_redacted(self):
        for value in [{'private': 1}, ['private'], 12, False, 'sk-private',
                      'ghp_private', 'private\n', 'github_pat_private', 'p'*129]:
            records = [dict(ROW, owner=value)]
            report = owner_field_report(records, **OK)
            self.assertEqual((report['rejected'], report['status'], report['count']),
                             (1, 'incomplete', 1))
            self.assertNotIn('private', encode_report(records, **OK))
        for title in ['x'*77, 'private\n', None, ['private']]:
            self.assertEqual(owner_field_report([dict(ROW, title=title)], **OK)['rejected'], 1)

    def test_bad_inventory(self):
        for records in [None, {}, [None], [{}], [dict(id=None)], [ROW, dict(id=1)],
                        [dict(id='sk-private')], [dict(id='ghp_private')],
                        [dict(id='bad\n')], [dict(id='x'*129)]]:
            with self.assertRaisesRegex(InventoryError, '^invalid inventory$'):
                encode_report(records, **OK)

    def test_conflicts(self):
        for value in ['team', 'other', None]:
            pair = [dict(ROW, owner='team'), dict(ROW, owner=value)]
            self.assertEqual(encode_report(pair, **OK), encode_report(pair[::-1], **OK))
            report = owner_field_report(pair, **OK)
            self.assertEqual(report['conflicts'], [inventory_ref('workload-a')])
            self.assertEqual((report['count'], report['status']), (0, 'incomplete'))

    def test_coverage(self):
        for flags in [{}, dict(source_fresh=True), dict(scope_complete=True)]:
            self.assertEqual(owner_field_report([], **flags)['status'], 'incomplete')
        self.assertEqual(owner_field_report([], **OK)['status'], 'complete')
        for value in [None, 1, 'true']:
            with self.assertRaises(InventoryError):
                owner_field_report([], source_fresh=value)
        self.assertEqual(owner_field_report([ROW])['stale'], 1)
        for value in [True, None, 0]:
            report = owner_field_report([dict(ROW, stale=value)], **OK)
            self.assertEqual((report['stale'], report['status']), (1, 'incomplete'))

    def test_unknown_state(self):
        for row in [dict(id='a'), dict(ROW, state='unknown'), dict(ROW, state='Active'),
                    dict(ROW, state=None), dict(ROW, state=['active'])]:
            report = owner_field_report([row], **OK)
            self.assertEqual((report['unknown_state'], report['status']), (1, 'incomplete'))

    def test_realistic_metadata_keys(self):
        uuid = 'c90dd352-7adb-4050-a24c-c960f62ac788'
        for key in [uuid, 'analytics-workload-service-in-northern-region-01',
                    'asia-pacific-ops', 'token-service', 'secret-manager',
                    'bearer-service', 'akia-ops', 'token-exchange-service-prod',
                    'secret-rotation-controller', 'task-runner', 'risk-assessment', 'glplatform', 'glpatrol-service',
                    'platform/region-north/analytics-workload-service-01']:
            report = owner_field_report([dict(ROW, id=key, owner=uuid),
                                         dict(ROW, id='b', owner=key)], **OK)
            self.assertEqual((report['status'], report['count'], report['rejected']),
                             ('complete', 0, 0))
            self.assertEqual(owner_field_report([dict(ROW, id=key)], **OK)['missing'], [inventory_ref(key)])

    def test_credential_shapes(self):
        fixtures = [prefix + 'example' for prefix in
                    ('eyJ', 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_',
                     'sk-', 'xoxb-', 'xoxp-', 'xoxa-', 'xoxr-', 'xoxs-')]
        fixtures += [prefix + 'X' * 16 for prefix in
                     ('AKIA', 'ASIA', 'token:', 'token_', 'token-',
                      'secret:', 'secret_', 'secret-', 'bearer:')]
        fixtures += [p + label + 'Z' * 16 for p in ('svc-', 'svc_')
                     for label in ('AKIA', 'ASIA')]
        fixtures += ['Z' * 32, 'AbCdEfGhIjKlMnOpQrStUvWxYz-0123456789_abcdefGHIJKLMNop']
        for sample in fixtures:
            for value in [sample, sample.swapcase()]:
                with self.assertRaisesRegex(InventoryError, '^invalid inventory$'):
                    encode_report([dict(ROW, id=value)], **OK)
                records = [dict(ROW, owner=value)]
                report = owner_field_report(records, **OK)
                self.assertEqual((report['status'], report['rejected'], report['count']),
                                 ('incomplete', 1, 1))
                self.assertNotIn(value, encode_report(records, **OK))

    def test_evidence_staleness(self):
        for value in (True, None, 0, False):
            row = dict(ROW, _stale=value, stale=False)
            result = owner_field_report([row], **OK)
            self.assertEqual(result['stale'], int(value is not False))
            self.assertEqual(result['rejected'], int(type(value) is not bool))
            self.assertEqual(result['status'], 'complete' if value is False else 'incomplete')
        reverse = dict(ROW, _stale=False, stale=True)
        self.assertEqual(owner_field_report([reverse], **OK)['status'], 'incomplete')

    def test_opaque_and_delimited_identifiers(self):
        alphabet = 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789AbCd'
        samples = [alphabet[:10]+sep+alphabet[10+len(sep):] for sep in ('/', '+', '/+')]
        samples += [alphabet[:10]+'-_/'+alphabet[13:],
                    alphabet[:30]+'-_', alphabet[:37]+'-_']
        for sample in samples:
            for value in (sample, 'svc:'+sample, 'svc/'+sample, sample+'@site'):
                record = dict(ROW, id=value)
                for records in ([record], [record, record]):
                    with self.assertRaisesRegex(InventoryError, '^invalid inventory$'):
                        encode_report(records, **OK)
                report = owner_field_report([dict(ROW, owner=value)], **OK)
                self.assertEqual((report['rejected'], report['count'], report['status']),
                                 (1, 1, 'incomplete'))
                self.assertNotIn(value, str(report))

    def test_never_export_raw_metadata(self):
        for records in ([ROW], [ROW, ROW]):
            self.assertNotIn(ROW['id'], encode_report(records, **OK))
            self.assertIn(inventory_ref(ROW['id']), encode_report(records, **OK))

    def test_nested_labels(self):
        from itertools import product
        for label, sep, prefix, suffix, payload in product(
                ('token', 'secret', 'bearer'), (':', '_', '-', '.', '/', '+', '@'),
                ('', 'svc:', 'svc/', 'svc.', 'svc+', 'svc@', 'svc-', 'svc_'),
                ('', '@site', '/site', ':site', '.site', '+site'),
                ('X' * 16, 'Ab3dEf6h-Jk9mNp2r', 'Ab3dEf6h_Jk9mNp2r')):
            text = prefix + label + sep + payload + suffix
            for value in (text, text.swapcase()):
                record = dict(ROW, id=value)
                for records in ([record], [record, record]):
                    with self.assertRaisesRegex(InventoryError, '^invalid inventory$'):
                        encode_report(records, **OK)
                records = [dict(ROW, owner=value)]
                result = owner_field_report(records, **OK)
                self.assertEqual((result['rejected'], result['count'], result['status']),
                                 (1, 1, 'incomplete'))
                self.assertNotIn(value, encode_report(records, **OK))

    def test_chained_labels(self):
        from itertools import product
        labels = ('token', 'secret', 'bearer')
        seps = (':', '_', '-', '.', '/', '+', '@')
        cases = ['token/service', 'token-a-b/secret-ab3def6h-jk9mnp2r', 'token-a-b/Ab3dEf6hJk9mNp2r']
        for first, second, outer, inner, joiner, value in product(
                labels, labels, seps, seps, ('', 'a-b/'),
                ('x'*16, 'X'*16, 'Ab3dEf6hJk9mNp2r', 'ab3def6h-jk9mnp2r')):
            nested = first + outer + joiner + second + inner + value
            cases.extend([nested, 'svc:' + nested.swapcase() + '@site'])
        for delim in ('', ':', '_', '-', '.', '/', '+', '@'):
            cases.extend([delim.join(['svc', prefix + 'X'*20]) if delim else prefix + 'X'*20
                          for prefix in ('glpat-', 'GLPAT-')])
        for value in cases:
            row = dict(ROW, id=value)
            for rows in ([row], [row, row]):
                with self.assertRaisesRegex(InventoryError, '^invalid inventory$'):
                    encode_report(rows, **OK)
            rows = [dict(ROW, owner=value)]
            report = owner_field_report(rows, **OK)
            self.assertEqual((report['rejected'], report['count'], report['status']),
                             (1, 1, 'incomplete'))
            self.assertNotIn(value, encode_report(rows, **OK))

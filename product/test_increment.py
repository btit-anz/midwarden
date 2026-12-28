# SPDX-License-Identifier: Apache-2.0
import unittest

import name


class TestMissingAccountableOwners(unittest.TestCase):
    def test_filters_active_records_without_owner(self):
        records = [
            {'id': 'workload-b', 'state': 'active', 'title': 'B', 'owner': 'team-b'},
            {'id': 'workload-a', 'state': 'active', 'title': 'A'},
            {'id': 'workload-c', 'state': 'disabled', 'title': 'C'},
            {'id': 'workload-d', 'state': 'active', 'title': 'D', 'owner': ''},
        ]
        report = name.report_missing_accountable_owners(records)
        self.assertEqual(report['count'], 2)
        self.assertEqual([item['id'] for item in report['items']], ['workload-a', 'workload-d'])
        self.assertEqual(report['items'][0]['title'], 'A')

    def test_keeps_valid_owner_records_out(self):
        records = [
            {'id': 'workload-z', 'state': 'active', 'title': 'Z', 'owner': 'owner-z'},
            {'id': 'workload-a', 'state': 'active', 'title': 'A', 'owner': 'owner-a'},
        ]
        self.assertEqual(name.missing_accountable_owners(records), [])
        self.assertEqual(name.encode_report(records), '{"count":0,"format":"offline-inventory-v1","items":[],"status":"complete"}')

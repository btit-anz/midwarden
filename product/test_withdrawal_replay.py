# SPDX-License-Identifier: Apache-2.0
import unittest

from withdrawal_replay import replay_withdrawal_evidence


class WithdrawalReplayTests(unittest.TestCase):
    def setUp(self):
        self.primary_denial = dict(stage='target', outcome='denied', reason='withdrawn', at=10, route='primary', credential='old')
        self.late_success = dict(stage='target', outcome='success', at=12, route='primary', credential='old')
        self.alternate_success = dict(stage='target', outcome='success', at=11, route='alternate', credential='new')
        self.gateway_outage = dict(stage='gateway', outcome='denied', reason='outage', at=9, route='primary', credential='old')

    def test_replays_primary_and_late_success(self):
        result = replay_withdrawal_evidence([self.primary_denial, self.late_success])
        self.assertFalse(result['confirmed'])
        self.assertEqual(result['status'], 'exception')
        self.assertEqual(result['primary'][0]['reason'], 'withdrawn')
        self.assertEqual(result['late'], [self.late_success])
        self.assertEqual(result['alternate'], [])
        self.assertFalse(result['outage'])

    def test_preserves_alternate_route_without_confirming_outage(self):
        result = replay_withdrawal_evidence([self.primary_denial, self.alternate_success, self.gateway_outage])
        self.assertFalse(result['confirmed'])
        self.assertTrue(result['outage'])
        self.assertIn(self.alternate_success, result['alternate'])
        self.assertEqual(result['status'], 'exception')

    def test_deduplicates_route_credential_pairs(self):
        duplicate = dict(self.alternate_success)
        result = replay_withdrawal_evidence([self.primary_denial, duplicate, self.late_success])
        self.assertEqual(result['alternate'].count(self.alternate_success), 1)
        self.assertEqual(result['late'], [self.late_success])

    def test_order_and_outage(self):
        replay = replay_withdrawal_evidence
        a, b = self.primary_denial, self.late_success
        self.assertEqual(replay([a,b]), replay([b,a,b]))
        self.assertFalse(replay([a])['confirmed'])
        self.assertFalse(replay([a,self.gateway_outage])['confirmed'])
        self.assertFalse(replay([a,self.alternate_success])['confirmed'])

    def test_contract(self):
        replay = replay_withdrawal_evidence
        a,b = self.primary_denial,self.late_success
        alt = self.alternate_success
        self.assertEqual(replay([a,alt,alt]),replay([a,alt]))
        newer = dict(b,credential='new')
        self.assertEqual(replay([a,newer])['late'],[])
        self.assertEqual(replay([a,newer])['alternate'],[newer])
        self.assertEqual(replay([a,dict(a,credential='new',at=11),b,dict(b,at=14)])['late'],[b,dict(b,at=14)])
        for rows in ([a],[b],[a,dict(b,at=9)],[a,dict(b,stage='gateway')]):
            self.assertEqual(replay(rows)['status'],'inconclusive')
        self.assertEqual(replay([a,dict(b,at=10)])['status'],'exception')
        for reason in ['Outage','timeout','unavailable','']:
            self.assertTrue(replay([a,dict(self.gateway_outage,reason=reason)])['outage'])
        replay([dict(a,at=4102444799)]*1024)
        self.assertRaises(ValueError,replay,[a]*1025)
        for field in ['route','credential']:
            for bad in ['eyJ','ghp_','github_pat_','sk-','AKIA','token:bad','unknown','x'*129,'a'+chr(10)]:
                with self.assertRaises(ValueError) as err:
                    replay([dict(a,**{field:bad})])
                self.assertNotIn(bad,str(err.exception))
        for item in [None,{},dict(a,reason='odd'),dict(a,foo=True),dict(a,stage='other'),dict(a,outcome='other')]+[dict(a,at=x) for x in [-1,True,4102444800]]:
            self.assertRaises(ValueError,replay,[item])

    def test_invalid_inputs_rejected(self):
        for value in [None, {}, [dict(self.primary_denial, route='')], [dict(self.primary_denial, route=None)], 'bad']:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    replay_withdrawal_evidence(value)

    def test_empty_replay_is_inconclusive(self):
        result = replay_withdrawal_evidence([])
        self.assertEqual(result['status'], 'unknown')
        self.assertFalse(result['confirmed'])
        self.assertEqual(result['primary'], [])
        self.assertEqual(result['late'], [])
        self.assertEqual(result['alternate'], [])
        self.assertEqual(result['replay_id'], '0' * 64)


if __name__ == '__main__':
    unittest.main()

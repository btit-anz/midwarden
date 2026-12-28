# SPDX-License-Identifier: Apache-2.0
import unittest

from descriptive_module import describe_operation_target_evidence


class DescriptiveModuleTests(unittest.TestCase):
    def test_joins_verified_fields(self):
        result = describe_operation_target_evidence(
            'deploy', 'r1', 'source-a', 'route-x',
            {'operation': 'deploy', 'revision': 'r1', 'source': 'source-a', 'route': 'route-x', 'durableReceipt': 'rcpt-9'}
        )
        self.assertEqual(result, dict(
            operation='deploy', revision='r1', source='source-a', route='route-x', receipt='rcpt-9'))

    def test_missing_or_mismatched_receipt_is_unknown(self):
        for receipt in (None, {}, {'operation': 'deploy'}, {'operation': 'deploy', 'revision': 'r1', 'source': 'source-a', 'route': 'other', 'durableReceipt': 'rcpt-9'}, {'operation': 'deploy', 'revision': 'r1', 'source': 'source-a', 'route': 'route-x'}):
            result = describe_operation_target_evidence('deploy', 'r1', 'source-a', 'route-x', receipt)
            self.assertEqual(result['receipt'], 'unknown')

    def test_rejects_empty_join_fields(self):
        for args in [('', 'r1', 'source-a', 'route-x'), ('deploy', '', 'source-a', 'route-x'), ('deploy', 'r1', '', 'route-x'), ('deploy', 'r1', 'source-a', '')]:
            with self.assertRaises(ValueError):
                describe_operation_target_evidence(*args)

    def test_does_not_infer_from_response_like_payload(self):
        payload = {'operation': 'deploy', 'revision': 'r1', 'source': 'source-a', 'route': 'route-x', 'durableReceipt': 'rcpt-9', 'response': {'status': 'ok'}}
        result = describe_operation_target_evidence('deploy', 'r1', 'source-a', 'route-x', payload)
        self.assertEqual(result['receipt'], 'rcpt-9')
        self.assertNotIn('response', result)


if __name__ == '__main__':
    unittest.main()

import unittest
from unittest.mock import patch

import kernel


class ScopeDriftTests(unittest.TestCase):
    def test_equal_counts_replacement_detected_by_population_digest(self):
        class C:
            def __init__(self):
                self.rows = [{'asof': 10, 'body': kernel.canonical([{'kind': 'asset', 'id': 'a1'}]), 'fingerprint': kernel.digest([{'kind': 'asset', 'id': 'a1'}])}]
            def execute(self, sql, params=()):
                if sql.startswith('SELECT asof,body,fingerprint FROM snapshots'):
                    return type('R', (), {'fetchone': lambda self2: self.rows[0]})()
                raise AssertionError(sql)
        c=C()
        with patch('kernel.clock', return_value=20), patch('kernel.validate', return_value=True), patch('kernel.journal', return_value='h'):
            ok=kernel.snapshot(c,'src',[{'kind': 'asset', 'id': 'a2'}],11,'actor')
        self.assertFalse(ok)

    def test_duplicate_and_out_of_order_replay(self):
        class C:
            def __init__(self):
                self.rows = [{'asof': 10, 'body': kernel.canonical([{'kind': 'asset', 'id': 'a1'}]), 'fingerprint': kernel.digest([{'kind': 'asset', 'id': 'a1'}])}]
            def execute(self, sql, params=()):
                if sql.startswith('SELECT asof,body,fingerprint FROM snapshots'):
                    return type('R', (), {'fetchone': lambda self2: self.rows[0]})()
                if sql.startswith('INSERT OR REPLACE INTO snapshots'):
                    self.rows[0]={'asof': params[1], 'body': params[3], 'fingerprint': params[4]}
                    return type('R', (), {})()
                raise AssertionError(sql)
        c=C()
        with patch('kernel.clock', return_value=20), patch('kernel.validate', return_value=True), patch('kernel.journal', return_value='h'):
            self.assertFalse(kernel.snapshot(c,'src',[{'kind': 'asset', 'id': 'a1'}],10,'actor'))
            self.assertTrue(kernel.snapshot(c,'src',[{'kind': 'asset', 'id': 'a1'},{'kind': 'asset', 'id': 'a2'}],11,'actor'))


if __name__ == '__main__':
    unittest.main()
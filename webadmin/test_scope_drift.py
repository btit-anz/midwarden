import unittest
import kernel

class ScopeDriftTests(unittest.TestCase):
    def test_scope(self):
        rows=[dict(kind='asset',id=x) for x in ('a','b')]
        profile=dict(source='src',scope='assets',scope_version='v1')
        profile['population_digest']=kernel.population_digest(profile,rows)
        for bad in (rows[:1],rows[:1]*2,[rows[0],dict(kind='asset',id='c')]):
            with self.assertRaises(ValueError):
                kernel.check_scope(profile,dict(scope_version='v1',facts=bad))
        for field in ('source','scope','scope_version'):
            other={**profile,field:'different'}
            with self.assertRaises(ValueError):
                kernel.check_scope(other,dict(scope_version=other['scope_version'],facts=rows))
        kernel.check_scope(profile,dict(scope_version='v1',facts=rows[::-1]))


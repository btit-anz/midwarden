# SPDX-License-Identifier: Apache-2.0
import itertools
import unittest
from contract import native
from interop import BASE, LIST, directory, authzen, https_reader


def run(batch):
    return native(batch, '.bin/mw-native')


def page(items, total=None, start=1):
    return dict(schemas=[LIST], totalResults=len(items) if total is None else total,
                startIndex=start, itemsPerPage=len(items), Resources=items)


class Review(unittest.TestCase):
    def setUp(self):
        self.pages = {
            '/Schemas': page([dict(id=BASE+k) for k in ('User', 'Group')]),
            '/Users?startIndex=1&count=100&attributes=id,active':
                page([dict(id='a', schemas=[BASE+'User'], active=True)], 2),
            '/Users?startIndex=2&count=100&attributes=id,active':
                page([dict(id='b', schemas=[BASE+'User'], active=False)], 2, 2),
            '/Groups?startIndex=1&count=100&attributes=id,members':
                page([dict(id='g', schemas=[BASE+'Group'], members=[
                    dict(value='a'), dict(value='b'), dict(value='outside')]),
                      dict(id='g2', schemas=[BASE+'Group'])])
        }
        self.policy = dict(source='policy', requestId='1', run='r',
                           request=dict(subject=dict(type='user', id='u'),
                                        resource=dict(type='file', id='f'),
                                        action=dict(name='read')), response=dict(decision=True))
        self.target = dict(source='app', requestId='1', run='r',
                           request=self.policy['request'], allowed=True)

    def test_native_limits(self):
        self.assertEqual(run([(4,[1,1,100,100]), (4,[1,1,101,100]), (4,[1,0,0,100]),
                              (5,[1,0,100]), (5,[1,100,100]), (5,[1,101,100])]),
                         ['exception','supported','inconclusive','inconclusive','exception','supported'])
        for x in ([-1,1,1],[1,2**32,3],[1,True,1],[1,0]):
            with self.assertRaises(ValueError):
                run([(5,x)])

    def test_all_decision_pairs(self):
        bits = list(itertools.product(range(4), repeat=3))
        for kind in (6,7):
            results = run([(kind, list(b)) for b in bits])
            for (a,b,c), result in zip(bits, results, strict=True):
                known = c == 1 and a in ((1,) if kind == 6 else (1,2)) and b in (1,2)
                self.assertEqual(result, ('supported' if a == b else 'exception')
                                 if known else 'inconclusive')

    def test_groups(self):
        result = directory(self.pages.__getitem__, run)
        self.assertEqual([r['verdict'] for r in result['directMemberships']],
                         ['supported', 'exception', 'inconclusive'])
        self.assertEqual(result['missingMemberLists'], ['g2'])
        self.assertEqual(result['agentIdentity'], 'unverified')

    def test_page_integrity(self):
        key = next(k for k in self.pages if 'startIndex=2' in k)
        for patch in (dict(startIndex=1), dict(totalResults=3), dict(Resources=[]),
                      dict(Resources=[dict(id='a', schemas=[BASE+'User'])])):
            pages = {**self.pages, key: dict(self.pages[key], **patch)}
            with self.assertRaises(ValueError):
                directory(pages.__getitem__, run)

    def test_reject_unsafe_endpoint(self):
        for endpoint in ['http://example.org', 'https://a:b@example.org', 'https://example.org?x']:
            with self.assertRaises(ValueError):
                https_reader(endpoint, 'unused')

    def test_decisions(self):
        def check(p, t):
            return authzen(p, t, run)['agreement']
        self.assertEqual(check(self.policy, self.target), 'supported')
        self.assertEqual(check(self.policy, dict(self.target, allowed=False)), 'exception')
        self.assertEqual(check(dict(self.policy,response={'decision':False}),
                               dict(self.target,allowed=False)), 'supported')
        for patch in [dict(run='q'), dict(requestId='2'), dict(source='policy'), dict(allowed=None),
                      dict(request=dict(self.policy['request'], context={'recipient':'other'}))]:
            self.assertEqual(check(self.policy, dict(self.target, **patch)), 'inconclusive')
        self.assertEqual(check(dict(self.policy, response=None), self.target), 'inconclusive')
        with self.assertRaises(ValueError):
            check(dict(self.policy,response=dict(decision='true')), self.target)


if __name__ == '__main__':
    unittest.main()

"""Offline mutation checks for each available branch's checked-in evidence."""
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

import audit_sites
from join import LIVE, PLATFORMS


def switch_sample(image):
    targets = [0x7ce84, 0x7ce88, *range(0x12000, 0x1201e)]
    return dict(sha256=image, selector_inputs=32, default_controls=2, transfers=7,
                selector_pairs=[['0x7ce82', hex(t)] for t in targets],
                cold_pairs=[['0x7ce82', '0x7ce84']])


class TestSiteAccounting(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / 'live'
        for p in ('finish/sites.csv', 'finish/remaining.csv', 'finish/checks.json',
                  'gaps/ps2/sites.csv'):
            (self.root.parent / p).parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(LIVE.parent / p, self.root.parent / p)
        self.root.mkdir()
        for p in PLATFORMS:
            for src in (LIVE / p).rglob('*.json'):
                dest = self.root / src.relative_to(LIVE)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dest)
        if not any(self.root.iterdir()):
            self.skipTest('requires at least one checked-out platform')

    def mutated(self, platform, name, change):
        path = self.root / platform / name
        original = path.read_bytes()
        data = json.loads(original)
        change(data)
        path.write_text(json.dumps(data))
        with self.assertRaises(ValueError, msg=name):
            audit_sites.recount(platform, self.root)
        path.write_bytes(original)

    def test_graph(self):
        for p in PLATFORMS:
            if not (self.root / p).exists():
                continue
            with self.subTest(platform=p):
                data = audit_sites.recount(p, self.root)
                self.assertEqual(data['sites'], data['in_image'] + data['external']
                                 + data['caller'] + data['conditional'])
                self.mutated(p, 'graph.json', lambda g: g.update(bound=g['bound'] + 1))
                self.mutated(p, 'graph.json', lambda g: g.update(added_sites=g['added_sites'] + 1))
                self.mutated(p, 'graph.json', lambda g: g['differential'].update(recorded_pairs=0))

    def test_supplement(self):
        if not (self.root / 'xbox').exists():
            self.skipTest('requires Xbox evidence')
        where = self.root / 'xbox/cold/receipt.json'
        where.parent.mkdir(exist_ok=True)
        # The test works with or without a real cold receipt in the checkout.
        where.unlink(missing_ok=True)
        for receipt in ("vulkan.json","media.json"):
            where.with_name(receipt).unlink(missing_ok=True)
        base = audit_sites.recount('xbox', self.root)
        image = audit_sites.read(self.root / 'xbox/graph.json')['sha256']
        existing = ['0x7ce82', '0x7ce84']
        extra = ['0x7ce82', '0x7ce88']
        sample = switch_sample(image)
        sample['cold_pairs'] = [existing, extra, extra, ['0xaa66d', '0x1b000'],
                                ['0x11001', '0x12001'], ['0x80bbe', '0x800000b5'],
                                ['0x11002', '0x70011002']]
        where.write_text(json.dumps(sample))
        supplement = {}
        self.assertEqual(audit_sites.recount('xbox', self.root, supplemental=supplement), base)
        report = supplement['xbox']
        self.assertEqual(report['overlap_pairs'], 2)
        self.assertEqual(report['selector']['new_pairs'], 31)
        combined = report['combined']
        self.assertEqual(combined['observed_pairs'], 36)
        self.assertEqual(combined['new_pairs'], 33)
        self.assertEqual(combined['already_recorded'], 1)
        self.assertEqual(combined['kernel_pairs'], 1)
        self.assertEqual(combined['extended_sites'], ['0x7ce82'])
        self.assertEqual(combined['unbound_sites'], ['0xaa66d'])
        self.assertEqual(combined['untracked_sites'], ['0x11001'])
        self.assertEqual(combined['outside_text'], [['0x11002', '0x70011002']])
        self.assertEqual(report['cold']['new_targets']['0x7ce82'], ['0x7ce88'])

    def test_bad_supplement(self):
        valid = switch_sample('f' * 64)
        selector = valid['selector_pairs']
        for patch in (dict(sha256='0'*64), dict(cold_pairs=[]),
                      dict(transfers=0), dict(selector_inputs=31), dict(default_controls=1),
                      dict(selector_pairs=selector[:-1]),
                      dict(selector_pairs=selector[:-1] + [selector[0]]),
                      dict(selector_pairs=selector[:-1] + [['0x7ce83', '0x7ce84']]),
                      dict(cold_pairs=[['0x7ce82', '0x100000000']]),
                      dict(cold_pairs=[['0x7ce82', 1]]), dict(cold_pairs=[['0x7ce82']])):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                audit_sites.xbox_supplement({**valid, **patch}, valid['sha256'], set(), set(), {})

    def test_proofs(self):
        for p in ('gamecube', 'wii'):
            if (self.root / p).exists():
                self.mutated(p, 'paths.json', lambda g: g['sites'][0].update(transfers={}))
                self.mutated(p, 'checks.json', lambda g: g.update(sha256='0' * 64))
                if (self.root / p / 'cold.json').exists():
                    self.mutated(p, 'cold.json', lambda g: g['transfers'][0].update(target='0x1'))
        if (self.root / 'ps2').exists():
            self.mutated('ps2', 'review.json', lambda g: g['sites'][0].update(result='conditional'))
        if (self.root / 'xbox').exists():
            self.mutated('xbox', 'hardware/l4-fields.json', lambda g: g.update(sites=89))
            self.mutated('xbox', 'xbox.json', lambda g: g['edges'].append(g['edges'][0]))
            self.mutated('xbox', 'imports.json',
                         lambda g: next(iter(g['sites'].values())).update(target='0x80000000'))


if __name__ == '__main__':
    unittest.main()

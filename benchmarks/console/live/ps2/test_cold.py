"""Offline checks of release-entry evidence and rejected incomplete runs."""
import csv
import json
from pathlib import Path
from types import SimpleNamespace
import struct
from tempfile import TemporaryDirectory
import unittest

import audit_cold
import coldboot

HERE = Path(__file__).resolve().parent


def receipt(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


class ColdBoot(unittest.TestCase):
    def test_release(self):
        prior = receipt('boundary')
        cold = receipt('cold')
        self.assertEqual(cold['sha256'], prior['sha256'])
        self.assertEqual(cold['callbacks'], [])
        self.assertEqual(cold['updates'], 779)
        self.assertEqual(cold['module'], cold['build']['guest'])
        self.assertEqual(cold['module'], receipt('cold_callbacks')['module'])
        for key in ('host','guest','header','graph'):
            self.assertRegex(cold['build'][key], r'^[0-9a-f]{64}$')
        with (HERE.parents[1]/'gaps/ps2/sites.csv').open() as f:
            rows = list(csv.DictReader(f))
        sites = {r['site'] for r in rows}
        guards = {r['guard'] for r in rows if r['classification']=='memory_reader_disabled'}
        self.assertEqual(len(sites), 48)
        self.assertEqual(len(guards), 43)
        for mode in ('attack','idle'):
            probe = cold['cold_boot'][mode]
            self.assertEqual(probe['entry'], hex(coldboot.ENTRY))
            self.assertEqual(probe['checked_sites'], dict.fromkeys(sites, 0))
            self.assertEqual(set(probe['decoder_guard_hits']), guards)
            self.assertEqual({a:v for a,v in probe['decoder_guard_hits'].items() if v},
                             {'0x1063e8':88,'0x109548':89})
            self.assertEqual(probe['memory_image_loads'], 29)
            self.assertEqual(probe['empty_slot_checks'], 780)
            self.assertEqual(probe['text_checks'], 780)
            self.assertEqual(probe['draws'], 779)
            self.assertEqual(probe['matched_frames'], 30)
            self.assertRegex(probe['rgba_sha256'], r'^[0-9a-f]{64}$')
            self.assertGreater(probe['steps'], probe['blocks'])
            for key in ('cache','cache_aliases','vector_reads','unique_step_pcs','syscalls'):
                self.assertGreater(probe[key], 0)
            for key in ('sequence','transfers','pairs','draw_texture_transfers',
                        'frames','samples','samples_sha'):
                self.assertEqual(cold[mode][key], prior[mode][key])
            self.assertEqual(cold[mode]['generated'], cold[mode]['transfers'])
            self.assertEqual(probe['player']['600'][:3:2], ['30.000000', '10.000000'])
            if mode=='attack':
                self.assertEqual(probe['player']['730'][3], '2')
                self.assertEqual(probe['player']['735'][4], '1')
                self.assertLess(float(probe['player']['660'][2]), 10)
                self.assertLess(float(probe['player']['720'][0]), float(probe['player']['660'][0]))
            else:
                self.assertEqual(probe['player']['600'][:3], probe['player']['720'][:3])
                self.assertTrue(all(v[4]=='0' for v in probe['player'].values()))

    def test_reachability(self):
        summary = receipt('reach')
        self.assertEqual(summary['sha256'], receipt('cold')['sha256'])
        self.assertEqual(summary['graph_sha256'], receipt('cold')['build']['graph'])
        self.assertEqual(summary['runtime_pairs'], 167)
        self.assertEqual(summary['candidate_pairs'], 181)
        self.assertEqual(summary['constant_branches'], 1307)
        self.assertEqual(summary['caller_roots'], ['0x102780','0x102dc0'])
        walks = summary['walks']
        self.assertEqual(len(walks['release']['callback_sites']), 37)
        self.assertEqual(walks['release_guarded']['callback_sites'], [])
        self.assertEqual(walks['extended_guarded']['callback_sites'], [])
        self.assertEqual(walks['extended_guarded']['guards'], 46)
        self.assertEqual(walks['candidate_guarded']['callback_sites'], [])
        self.assertEqual(walks['candidate_extended_guarded']['callback_sites'], [])
        self.assertGreaterEqual(walks['candidate_guarded']['nodes'], walks['release_guarded']['nodes'])
        self.assertGreaterEqual(walks['candidate_extended_guarded']['nodes'],
                                walks['extended_guarded']['nodes'])
        optional = set(receipt('callers')['sites'])
        self.assertEqual(set(walks['extended']['callback_sites']), optional-{'0x1027f8','0x102e24'})
        self.assertEqual(set(walks['public']['callback_sites']), optional)

    def test_enabled_paths(self):
        data = receipt('cold_callbacks')
        for key in ('reader','decode','callers'):
            old = receipt(key)
            old.pop('module')
            self.assertEqual(data['checks'][key], audit_cold.digest(old))

    def test_reject_wrong_module_and_changed_result(self):
        with TemporaryDirectory() as d:
            results = Path(d)
            report = receipt('callers')
            (results/'callers.json').write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError,'different generated module'):
                audit_cold.check(HERE,results,'0'*64)
            report['trials'] -= 1
            (results/'callers.json').write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError,'outputs differ'):
                audit_cold.check(HERE,results,report['module'])

    def test_reject_incomplete(self):
        sites = {int(k,16) for k in receipt('callers')['sites']}
        generated = {(0x100190,0x126ec0):1, (0x1001a8,0x135d98):1}
        fake = SimpleNamespace(generated=generated, all=generated.copy(), z={'steps':20,'calls':5},
                               text_checks=780, cpc={0x123000:779}, seconds=1)
        lines = ['entry_checked 001000d8',
                 'cold entry=001000d8 unique=16 syscalls=1 cache=1 aliases=1 vector=1',
                 *[f'coldsite {s:08x} 0' for s in sorted(sites)]]
        with TemporaryDirectory() as d:
            folder = Path(d)
            elf = folder/'entry'
            elf.write_bytes(bytes(24)+struct.pack('<I', coldboot.ENTRY))

            def check(values):
                (folder/'events.log').write_text('\n'.join(values))
                return coldboot.check(folder,elf,fake,sites)

            self.assertEqual(check(lines)['entry'], '0x1000d8')
            for corrupt in (lines[1:], lines[:-1], lines + [lines[-1]],
                            lines[:-1] + [lines[-1][:-1]+'1']):
                with self.assertRaises(ValueError):
                    check(corrupt)
            fake.all[(0x100200,0x100210)] = 1
            with self.assertRaises(ValueError):
                check(lines)
            fake.all = generated.copy()
            fake.cpc[0x123000] = 778
            with self.assertRaises(ValueError):
                check(lines)


if __name__=='__main__':
    unittest.main()

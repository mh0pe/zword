"""Check per-site scope and cross-run invariants without game files."""
from collections import Counter
import csv
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
CONSOLE = HERE.parents[1]


class EE(unittest.TestCase):
    def test_callers(self):
        data = json.loads((HERE/'callers.json').read_text())
        with (CONSOLE/'gaps/ps2/sites.csv').open() as fp:
            rows = {r['site']:r for r in csv.DictReader(fp)}
        self.assertEqual(set(data['sites']),set(rows))
        self.assertEqual(len(rows),48)
        self.assertEqual(data['trials'],96)
        self.assertEqual(data['game_targets_added'],0)
        self.assertEqual(data['refill_sequences'],2)
        self.assertEqual(data['operands'],dict(Counter(r['callback'] for r in rows.values())))
        for addr, item in data['sites'].items():
            row = rows[addr]
            self.assertEqual(item['operand'],row['callback'])
            self.assertLess(int(item['start'],16),int(addr,16))
            self.assertGreater(item['instructions'],2)
            self.assertNotIn('target',item)

    def test_reader(self):
        data = json.loads((HERE/'reader.json').read_text())
        calls = json.loads((HERE/'callers.json').read_text())
        old = json.loads((CONSOLE/'bindings/ps2/source_mode.json').read_text())
        self.assertEqual(old['source_manifest_sha256'],data['source'])
        self.assertEqual(data['sha256'],calls['sha256'])
        self.assertEqual(data['module'],calls['module'])
        self.assertEqual(data['cases'],408)
        self.assertEqual(data['by_format'],dict(tga=255,png=85,jpeg=68))
        self.assertEqual(data['accepted'],289)
        self.assertEqual(data['calls'],1507)
        self.assertEqual(data['ee_mult'],['0x1071e8'])
        self.assertEqual(len(set(data['sites'])),11)
        self.assertTrue({'0x102e24','0x104c10'} <= set(data['sites']) <= set(calls['sites']))
        self.assertRegex(data['trace'],r'^[0-9a-f]{64}$')

    def test_decoders(self):
        info = json.loads((HERE/'reader.json').read_text())
        load = json.loads((HERE/'decode.json').read_text())
        calls = json.loads((HERE/'callers.json').read_text())
        for name in ('sha256','module','source'):
            self.assertEqual(info[name],load[name])
        self.assertEqual(load['cases'],{'0x102780':49, '0x1048d0':96,
                                       '0x104d50':96, '0x105380':96})
        sites = {a for a,row in calls['sites'].items() if row['operand'].startswith('io.')}
        self.assertEqual(len(sites),45)
        self.assertEqual(set(info['sites']) | set(load['sites']),sites)
        self.assertTrue(all(n>0 for n in load['sites'].values()))
        self.assertEqual(sum(load['sites'].values()),1119)
        self.assertRegex(load['trace'],r'^[0-9a-f]{64}$')

    def test_trace(self):
        old = json.loads((CONSOLE/'finish/receipt.json').read_text())
        new = json.loads((HERE/'boundary.json').read_text())
        trial = json.loads((HERE/'callers.json').read_text())
        self.assertEqual(old['elf_sha256'],new['sha256'])
        self.assertEqual(new['sha256'],trial['sha256'])
        self.assertEqual(new['module'],trial['module'])
        self.assertEqual(new['callbacks'],[])
        self.assertEqual(new['updates'],779)
        for mode in ('attack','idle'):
            a,b = old[mode],new[mode]
            self.assertEqual(a['player_samples'],b['samples'])
            self.assertEqual(a['play_sha256'],b['samples_sha'])
            self.assertEqual(a['pairs'],b['pairs'])
            self.assertEqual(b['draw_texture_transfers'],5131 if mode=='attack' else 5207)
            self.assertEqual(b['transfers'],34225 if mode=='attack' else 34274)
            self.assertEqual(a['transfers']['generated'],b['generated'])
            self.assertEqual({k:v['play']['sha256'] for k,v in a['frames'].items()},b['frames'])
            self.assertRegex(b['sequence'],r'^[0-9a-f]{64}$')
            for engine in ('c','play'):
                info = b['timing'][engine]
                self.assertLessEqual(info['draws_at_frontend'], b['draw_texture_transfers'])
                self.assertIn(info['extra_retro_runs'],range(4))


if __name__=='__main__':
    unittest.main()

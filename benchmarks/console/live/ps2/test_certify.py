"""Offline checks for the optional callback certificate."""
from collections import Counter
import csv
import json
from pathlib import Path
import unittest
from certify import traversal, IDENTITY

HERE = Path(__file__).resolve().parent
CONSOLE = HERE.parents[1]


class Certificate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (CONSOLE/'gaps/ps2/sites.csv').open() as fp:
            cls.rows = {r['site']:r for r in csv.DictReader(fp)}
        cls.report = json.loads((HERE/'certify.json').read_bytes())
        cls.sites = cls.report['sites']

    def test_entries(self):
        report = self.report
        old = json.loads((HERE/'reach.json').read_bytes())
        self.assertEqual((report['graph'],report['elf']),(IDENTITY,old['sha256']))
        self.assertEqual(report['graph'],old['graph_sha256'])
        self.assertEqual(report['nodes'],46141)
        self.assertEqual(report['edges'],51184)
        self.assertEqual(report['added_targets'],0)
        for k in ('constant_branches','runtime_pairs','candidate_pairs'):
            self.assertEqual(report[k],old[k])
        self.assertEqual(report['entry_nodes'],37476)
        self.assertEqual(report['extended_nodes'],37715)
        self.assertEqual({p for p,v in self.sites.items() if v['entry_path']},
                         set(old['walks']['release']['callback_sites']))
        self.assertEqual(len(self.sites),48)
        self.assertEqual(set(self.rows),set(self.sites))
        self.assertEqual(Counter(v['exclusion'] for v in self.sites.values()),
                         dict(no_api_entry=2,memory_context=43,empty_sdk_slot=3))
        for p,v in self.sites.items():
            row = self.rows[p]
            self.assertEqual(v['operand'],row['callback'])
            self.assertNotIn('target',v)
            if v['exclusion']=='no_api_entry':
                self.assertFalse(v['entry_path'])
                self.assertEqual(v['api'],row['entry'])
                self.assertEqual(report['boundaries'][row['entry']]['incoming'],[])
            else:
                self.assertEqual(v['branch'],row['guard'])
                self.assertEqual(v['successor'],row['observed_successor'])
                self.assertNotEqual(v['excluded_edge'],v['successor'])
                self.assertEqual(v['remaining_sites'],45)

    def test_reader_contract(self):
        pinned = json.loads((CONSOLE/'bindings/ps2/source_mode.json').read_bytes())
        app = self.report['application']
        self.assertEqual(app['manifest'],pinned['source_manifest_sha256'])
        self.assertEqual(app['functions'],103)
        self.assertEqual(app['application_root'],'stbi_load_from_memory')
        self.assertEqual(app['constructors'],{
            f'stbi_{operation}_from_{origin}':initializer
            for operation in ('load','info') for origin,initializer in (
                ('callbacks','stbi__start_callbacks'),('memory','stbi__start_mem'))})
        self.assertEqual(app['field_writes'],{
            'stbi__start_mem':2, 'stbi__start_callbacks':2,'stbi__refill_buffer':1})
        self.assertEqual(self.report['initializer'],{'0x10':'0x102678','0x20':'0x10267c'})
        self.assertEqual(self.report['boundaries']['0x102610']['incoming'],[['0x102f94','0x102610']])
        readers = {p:v for p,v in self.sites.items() if v['exclusion']=='memory_context'}
        self.assertEqual(Counter(v['field'] for v in readers.values()),
                         {'read_from_callbacks':35,'io.read':8})
        for p,v in readers.items():
            self.assertIn(self.rows[p]['guard_load'],v['loads'])
        self.assertEqual({p:v['loads'] for p,v in readers.items() if len(v['loads'])>1},
                         {'0x104c10':['0x104974','0x1049c8'],
                          '0x105e5c':['0x105700','0x105890'],
                          '0x1095a0':['0x109544','0x109738']})

    def test_sdk(self):
        self.assertEqual(self.report['sdk_stores'],['0x12ea30','0x12ea70','0x12ea84'])
        for addr in ('0x12ea28','0x12ea40'):
            self.assertEqual(self.report['boundaries'][addr]['incoming'],[])
        self.assertEqual({p:v['slot'] for p,v in self.sites.items() if 'slot' in v},
                         {'0x1287b8':'0x4c9184','0x12ead8':'0x4c97f4','0x12eb10':'0x4c97fc'})

    def test_traversal_rejects_an_alternate_path(self):
        graph = {1:{2},2:{1,3,4},3:{4},4:set()}
        self.assertEqual(traversal(graph,{1},(2,3)),{1,2,4})
        graph[4].add(3)
        self.assertIn(3,traversal(graph,{1},(2,3)))


if __name__ == '__main__':
    unittest.main()

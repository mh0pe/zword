import unittest
from rollup import aggregate


class Paired(unittest.TestCase):
    def test_totals_and_guard(self):
        cfg = {'inputs': [{'label': 'a'}, {'label': 'b'}], 'rounds': 3}
        export = dict(semantic='ok', details='ok', pins_and_metadata='ok',
                      rows=1, counts={'complete': 1})
        trials = []
        for build in ('stock', 'candidate'):
            for label, values in [('a', (1, 9, 1)), ('b', (9, 1, 1))]:
                for i, t in enumerate(values, 1):
                    dt = t * (1 if build == 'stock' else 2)
                    stats = dict(wall_s=dt, cpu_s=dt, rss_kib=t)
                    trials.append(dict(round=i, label=label, build=build,
                        metrics=dict(cold=stats, warm=stats),
                        exports=dict(cold=export, warm=export)))
        report, rows = aggregate(cfg, trials)
        cold = report['totals']['cold']
        self.assertEqual(cold['wall_s']['median'], {'stock': 10, 'candidate': 20})
        self.assertEqual(cold['rss_kib']['median']['stock'], 9)
        self.assertEqual(len(rows), 6)
        with self.assertRaises(ValueError):
            aggregate(cfg, trials[:-1])
        with self.assertRaises(ValueError):
            aggregate(cfg, trials + trials[:1])
        trials[-1]['exports']['cold'] = dict(export, pins_and_metadata='other')
        report, rows = aggregate(cfg, trials)
        self.assertEqual(report['verified'], {'a': True, 'b': False})
        self.assertIn('suite_warm\t0\t', rows[-1])

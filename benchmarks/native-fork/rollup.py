"""Summarize a complete pair matrix and optionally check timing credit with Lean."""
import argparse
import json
from math import isfinite
from pathlib import Path
from statistics import median
import subprocess

from compare_native import summary


def aggregate(cfg, data):
    labels = [x['label'] for x in cfg['inputs']]
    rounds = list(range(1, cfg['rounds'] + 1))
    builds = ('stock', 'candidate')
    runs = {(r['round'], r['label'], r['build']): r for r in data}
    if (not labels or not rounds or len(set(labels)) != len(labels)
            or len(runs) != len(data) or set(runs) != {
                (i, unit, k) for i in rounds for unit in labels for k in builds}):
        raise ValueError('incomplete, duplicate or unexpected observations')
    paired = summary(data)
    verified = {name: (r['rows'] > 0 and r['rows'] == sum(r['counts'].values())
                       and set(r['counts']) <= {'complete', 'partial'}
                       and r['exact_semantics'] and r['exact_metadata']
                       and r['exact_non_pin_details']) for name, r in paired.items()}
    totals = {}
    check_rows = []
    for phase in ('cold', 'warm'):
        totals[phase] = {}
        for field in ('wall_s', 'cpu_s', 'rss_kib'):
            reduce = max if field == 'rss_kib' else sum
            values = {k: [reduce(runs[i, name, k]['metrics'][phase][field] for name in labels)
                          for i in rounds] for k in builds}
            if not all(isfinite(t) and t > 0 for times in values.values() for t in times):
                raise ValueError('invalid sample')
            med = {k: median(values[k]) for k in builds}
            totals[phase][field] = dict(median=med, rounds=values,
                stock_over_candidate=med['stock'] / med['candidate'],
                paired_ratios=[x / y for x, y in zip(values['stock'], values['candidate'])])
        for name in labels:
            stat = paired[name]['median'][phase]['wall_s']
            check_rows.append((f'unit_{name}_{phase}', verified[name], stat))
        check_rows.append(('suite_' + phase, all(verified.values()), totals[phase]['wall_s']['median']))
    lines = ['timing\t{}\t{}\t{}\t{}'.format(name, int(ok), round(t['stock'] * 1e9),
                                             round(t['candidate'] * 1e9))
             for name, ok, t in check_rows]
    return dict(verified=verified, totals=totals), lines


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('results', type=Path)
    ap.add_argument('output', type=Path)
    ap.add_argument('--project', type=Path, help='prepared Lean audit directory')
    ap.add_argument('--lake', default='lake')
    args = ap.parse_args()
    config = json.loads((args.results / 'configuration.json').read_bytes())
    data = [json.loads(s) for s in (args.results / 'trials.jsonl').read_bytes().splitlines()]
    result, lines = aggregate(config, data)
    args.output.mkdir(mode=0o700)
    (args.output / 'aggregate.json').write_text(json.dumps(result, indent=2) + '\n')
    content = ''.join(line + '\n' for line in lines)
    (args.output / 'timings.tsv').write_text(content)
    if args.project:
        proc = subprocess.run([args.lake, 'env', 'lean', '--run', 'Audit.lean', '/dev/stdin'],
                              cwd=args.project, input=content, text=True, capture_output=True)
        if proc.returncode:
            raise RuntimeError(proc.stderr + proc.stdout)
        expected = []
        for line in lines:
            _, _, accept, a, b = line.split('\t')
            expected.append(line + '\t' + str(max(0, int(a) - int(b)) if accept == '1' else 0))
        if proc.stdout.splitlines() != expected:
            raise ValueError('unexpected Lean receipt')
        (args.output / 'timing-verdicts.tsv').write_text(proc.stdout)
    if not all(result['verified'].values()):
        raise SystemExit('one or more outputs differ or contain failed rows')


if __name__ == '__main__':
    main()

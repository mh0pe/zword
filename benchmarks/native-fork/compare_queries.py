"""Measure separate queries for new functions on a shared ELF store."""
import argparse
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools' / 'zword_fleet'))
from fleet import file_hash, run_group, digest


def addresses(path):
    table = subprocess.check_output(['readelf', '-Ws', path.resolve()],
                                    env={**os.environ, 'LC_ALL': 'C'}).decode(errors='replace')
    eligible = set()
    for line in table.splitlines():
        row = line.split()
        if len(row) >= 8 and row[3] == 'FUNC' and row[6].isdigit() and 12 < int(row[2], 0) < 1300:
            eligible.add(int(row[1], 16))
    ordered = sorted(eligible)
    n = min(5, len(ordered))
    if n < 2:
        raise ValueError('need at least two suitable ELF functions')
    return [ordered[i * len(ordered) // n] for i in range(n)]


def trial(exe, image, addrs, tmp):
    local = tmp / 'input'
    shutil.copyfile(image, local)
    args = argparse.Namespace(zword=exe, timeout=600)
    rows = []
    checksum = file_hash(image)
    for i, addr in enumerate(addrs):
        out = tmp / f'answer-{i}.jsonl'
        job = dict(input=checksum, base=None, functions={str(i): addr})
        start = time.perf_counter_ns()
        result = run_group(args, job, local, out)
        elapsed = (time.perf_counter_ns() - start) / 1e9
        pages = [json.loads(line)['page'] for line in out.read_bytes().splitlines()]
        pins = [(p['status'], p['analysis_status'], p['offset'],
                 p['decompilation']['artifact_id']) for p in pages]
        rows.append(dict(s=elapsed, status=result['status'], pages=len(pages), pin=digest(pins)))
    return dict(rows=rows, table_bytes=sum(p.stat().st_size for p in tmp.rglob('tables/v1/*.bin')))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ('stock', 'candidate', 'image', 'output'):
        ap.add_argument(arg, type=Path)
    ap.add_argument('--rounds', type=int, default=3)
    args = ap.parse_args()
    if args.rounds < 1:
        ap.error('rounds must be positive')
    exe = {'stock': args.stock.resolve(), 'candidate': args.candidate.resolve()}
    image = args.image.resolve()
    addrs = addresses(image)
    runs = []
    for i in range(args.rounds):
        for key in (list(exe) if i % 2 == 0 else list(reversed(exe))):
            with tempfile.TemporaryDirectory() as d:
                runs.append(dict(round=i+1, build=key, **trial(exe[key], image, addrs, Path(d))))
    match = len({tuple(x['pin'] for x in r['rows']) for r in runs}) == 1
    out = {}
    for key in exe:
        side = [r for r in runs if r['build'] == key]
        out[key] = dict(first=median(r['rows'][0]['s'] for r in side),
                        later=median(x['s'] for r in side for x in r['rows'][1:]),
                        bytes=median(r['table_bytes'] for r in side))
    info = dict(pins_equal=match, count=len(addrs), medians=out)
    with args.output.open('x') as f:
        json.dump(dict(**info, runs=runs), f, indent=2)
    print(json.dumps(info))
    if not match:
        raise SystemExit('result pins differed')


if __name__ == '__main__':
    main()

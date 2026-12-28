"""Collect diagnostic counters for the plain sweep path and subsequent reads."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import tempfile

from compare_native import digest, export_digest, match, timed, version_info


def counters(path):
    out = Counter()
    if not path.exists():
        return None
    for line in path.read_text().splitlines():
        for key, val in json.loads(line).items():
            if isinstance(val, list):
                out[key + '_count'] += val[0]
                out[key + '_ns'] += val[1]
            elif isinstance(val, int) and key not in {'pid', 'units'}:
                out[key] += val
    return out


def trace(exe, image, n, folder):
    metrics = {}
    store = folder / 'store'
    state = folder / 'state'
    state.mkdir(mode=0o700)
    os.environ['ZWORD_STATE_DIR'] = str(state)

    def call(label, *args):
        events = folder / f'{label}.jsonl'
        os.environ['ZWORD_IO_STATS'] = str(events)
        reply, usage = timed([exe, *args, '--store', store], folder, label)
        metrics[label] = dict(**usage, events=counters(events), status=reply.get('status'))
        print(exe, label, round(usage['wall_s'], 3), reply.get('status'), flush=True)
        return reply

    prep = call('prepare', 'sweep-prepare', image)
    bid = prep['binary_id']
    if bid != digest(image):
        raise ValueError('expected original native bytes')
    sweep = call('run', 'sweep-run', bid, prep['sweep_id'], '--all', '--workers', str(n))
    if sweep['progress']['pending'] or sweep['published'] != prep['candidate_count']:
        raise ValueError('sweep incomplete')
    output = folder / 'check.tsv'
    check = call('reopen', 'sweep-export', bid, '--workers', str(n), '--output', output)
    hashes = export_digest(output)
    if (hashes['rows'] != check['exported'] or hashes['rows'] != prep['candidate_count']
            or set(hashes['counts']) - {'complete', 'partial'}):
        raise ValueError('invalid rows')
    result = dict(metrics=metrics, exports=hashes)
    search = call('search', 'search-const', bid, '42', '--where', 'code', '--source', 'functions',
                  '--budget-ms', '120000')
    result['search_hash'] = digest(folder / 'search.json')
    result['search_fields'] = sorted(search)
    result['search_complete'] = search.get('status') in {'partial', 'complete'}
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('stock', 'candidate', 'image', 'output'):
        ap.add_argument(name, type=Path)
    ap.add_argument('--workers', type=int, default=2)
    ap.add_argument('--reverse', action='store_true')
    args = ap.parse_args()
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    image = args.image.resolve()
    result = dict(sha256=digest(image), cpus=sorted(os.sched_getaffinity(0)), workers=args.workers)
    for name in (['candidate', 'stock'] if args.reverse else ['stock', 'candidate']):
        exe = getattr(args, name).resolve()
        with tempfile.TemporaryDirectory(dir=args.output) as tmp:
            result[name] = dict(build=version_info(exe), **trace(exe, image, args.workers, Path(tmp)))
        (args.output / f'{name}.json').write_text(json.dumps(result[name], indent=2))
    left, right = result['stock'], result['candidate']
    result['checks'] = match(left['exports'], right['exports'])
    result['search_raw_equal'] = left['search_hash'] == right['search_hash']
    (args.output / 'report.json').write_text(json.dumps(result, indent=2))
    if not all(result['checks'].values()):
        raise SystemExit('sweep export mismatch')


if __name__ == '__main__':
    main()

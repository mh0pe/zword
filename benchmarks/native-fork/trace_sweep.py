"""Profile complete fresh exports and verified replays separately from speed trials.

This Linux runner uses temporary stores, keeps the aggregate breakdown and
output fingerprints only, and checks a reference produced by replay.py.
"""
import argparse
import json
import os
from pathlib import Path
import tempfile

from compare_native import digest, export_digest, timed, validate_inputs, version_info
from replay import check_replay
from wall_trace import summarize


def trace_one(binary, row, reference, work, workers):
    if (reference['sha256'] != row['sha256'] or
            reference['base'] != row.get('base')):
        raise ValueError('mismatched input')
    state = work / 'state'
    state.mkdir(mode=0o700)
    os.environ['ZWORD_STATE_DIR'] = str(state)
    store = work / 'store'
    if 'base' in row:
        args = ['firmware', 'select', row['path'], '--arch', 'cortex-m', '--base', str(row['base'])]
    else:
        args = ['import', row['path']]
    identity, _ = timed([binary, *args, '--store', store], work, 'setup')
    bid = identity['binary_id']
    phases = {}
    for phase in ['first', 'repeat']:
        trace = work / (phase + '.bin')
        output = work / (phase + '.tsv')
        os.environ['ZWORD_WALL_TRACE'] = str(trace)
        try:
            reply, stats = timed([binary, 'sweep-export', bid, '--workers', str(workers),
                                  '--output', output, '--store', store], work, phase)
        finally:
            os.environ.pop('ZWORD_WALL_TRACE', None)
        if reply['sweep'].get('abandoned_workers', 0) or reply['sweep'].get('deadline_expired', 0):
            raise ValueError('incomplete worker trace')
        if phase == 'first':
            if not reply['prepared_pending'] or reply['prepared_pending'] != reply['candidate_count']:
                raise ValueError('expected a fresh sweep')
            sweep_id = reply['sweep_id']
        else:
            check_replay(reply, sweep_id)
        value = dict(**export_digest(output), bytes_sha256=digest(output))
        if (value != reference['output'] or reply['exported'] != value['rows'] or
                reply['candidate_count'] != value['rows'] or reply['binary_id'] != bid or
                reply['sweep']['progress']['pending']):
            raise ValueError(f"trace changed result for {row['label']} {phase}")
        info = summarize(trace)
        if not info['transitions'] or not 0 < info['elapsed_ns'] <= stats['wall_s'] * 1e9:
            raise ValueError('trace outside command duration')
        phases[phase] = dict(trace=info, stats=stats, trace_bytes=trace.stat().st_size,
                             output=value, prepared_pending=reply['prepared_pending'],
                             published=reply['sweep']['published'])
        print(row['label'], phase, value['rows'], info['transitions'],
              round(stats['wall_s'], 4), flush=True)
        output.unlink()
        trace.unlink()
    return dict(label=row['label'], sha256=row['sha256'], phases=phases)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'manifest', 'reference', 'output'):
        ap.add_argument(name, type=Path)
    ap.add_argument('--workers', type=int, default=4)
    args = ap.parse_args()
    if not 1 <= args.workers <= 64:
        ap.error('invalid worker count')
    os.umask(0o077)
    os.environ.pop('ZWORD_IO_STATS', None)
    os.environ.pop('ZWORD_WALL_TRACE', None)
    rows = validate_inputs(args.manifest)
    ref = [json.loads(line) for line in args.reference.read_text().splitlines()]
    refs = {item['label']: item for item in ref}
    if len(ref) != len(refs):
        raise ValueError('duplicate label in reference')
    binary = args.binary.resolve()
    facts = dict(build=version_info(binary), workers=args.workers,
                 cpus=sorted(os.sched_getaffinity(0)), reference=digest(args.reference))
    args.output.mkdir(mode=0o700)
    (args.output / 'environment.json').write_text(json.dumps(facts, indent=2))
    with (args.output / 'traces.jsonl').open('x') as f:
        for row in rows:
            with tempfile.TemporaryDirectory(dir=args.output) as folder:
                result = trace_one(binary, row, refs[row['label']], Path(folder), args.workers)
                print(json.dumps(result), file=f, flush=True)
    if version_info(binary) != facts['build']:
        raise ValueError('binary changed during run')


if __name__ == '__main__':
    main()

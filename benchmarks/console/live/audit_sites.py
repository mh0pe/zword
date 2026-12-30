"""Recount recorded destinations from the frozen ledger and platform receipts.

Run with one platform or with all four branches checked out together. The
result is an offline consistency check. It cannot prove a path unreachable.
"""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path

import join
from join import address, require


def read(path):
    return json.loads(path.read_bytes())


def by_pc(rows):
    lookup = {address(r['site']): r for r in rows}
    require(len(lookup) == len(rows), "duplicate instruction address")
    return lookup


def xbox_supplement(data, image, sites, pairs, imports):
    """Keep observations out of the graph until a new build verifies them."""
    require(isinstance(data, dict) and data.get('sha256') == image, 'wrong Xbox cold image')

    def parse(key):
        rows = data.get(key)
        require(isinstance(rows, list) and rows, f'missing {key}')
        require(all(isinstance(row, list) and len(row) == 2 for row in rows), f'invalid {key}')
        return {(address(site), address(target)) for site, target in rows}

    cold, selector = parse('cold_pairs'), parse('selector_pairs')
    require({a for a, _ in selector} == {0x7ce82}, 'unexpected selector site')
    require(data.get('selector_inputs') == len(data['selector_pairs']) == len(selector) == 32
            and data.get('default_controls') == 2, 'incomplete Xbox status switch test')
    require(type(data.get('transfers')) is int and data['transfers'] >= len(cold),
            'invalid Xbox cold transfer count')
    bound = {a for a, _ in pairs}
    kernel = {(address(pc), address(row['target'])) for pc, row in imports.items()}

    def compare(observed):
        # These limits describe the pinned XBE code mapping. A range check
        # alone does not establish a valid instruction or a reachable target.
        internal = {(a, b) for a, b in observed
                    if 0x11000 <= a < 0x1de000 and 0x11000 <= b < 0x1de000}
        extra = internal - pairs
        sources = {a for a, _ in extra}
        return dict(observed_pairs=len(observed), already_recorded=len(internal & pairs),
                    kernel_pairs=len(observed & kernel),
                    outside_text=[[hex(a), hex(b)] for a, b in sorted(observed - internal - kernel)],
                    new_pairs=len(extra),
                    extended_sites=list(map(hex, sorted(sources & bound))),
                    unbound_sites=list(map(hex, sorted((sources & sites) - bound))),
                    untracked_sites=list(map(hex, sorted(sources - sites))),
                    new_targets={hex(a): [hex(b) for pc, b in sorted(extra) if pc == a]
                                 for a in sorted(sources)})

    return dict(cold=compare(cold), selector=compare(selector),
                overlap_pairs=len(cold & selector), combined=compare(cold | selector))


def recount(platform, root=join.LIVE, *, supplemental=None):
    root = Path(root).resolve()
    join.verify(platform, root)
    folder = root / platform
    finish = root.parent / 'finish'
    pins = read(finish / 'checks.json')[platform]
    image = pins['image']
    with (finish / 'sites.csv').open(newline='') as stream:
        before = by_pc([r for r in csv.DictReader(stream) if r['platform'] == platform])
    prior = {(pc, address(t)) for pc, row in before.items()
             for t in row['recorded_targets'].split()}
    old = {a for a, _ in prior}
    require((len(before), len(prior), len(old)) ==
            (pins['sites'], pins['pairs'], pins['covered_sites']), 'stale original graph')
    rows = by_pc(read(folder / 'review.json')['sites'])
    require(set(before) - old == rows.keys(), 'review and original graph disagree')

    path = folder / (platform + '.json')
    additions = []
    if path.exists():
        manifest = read(path)
        require(manifest['version'] == 1 and manifest['platform'] == platform
                and manifest['sha256'] == image, 'manifest identity')
        additions = manifest['edges']
        require(all(r['kind'] in ('call', 'jump') for r in additions), 'transfer kind')
    added = {(address(r['site'], True), address(r['target'], True)) for r in additions}
    require(len(added) == len(additions) and not prior & added, 'duplicate in-image pair')
    sources = {a for a, _ in added}
    require(sources & rows.keys() == {a for a, r in rows.items() if r['result'] == 'in_image'},
            'unreviewed or missing binding')
    new = sources - before.keys()
    sites, bound = before.keys() | new, old | sources
    pairs = prior | added
    graph = read(folder / 'graph.json')
    expected = dict(platform=platform, sha256=image, gaps={}, previous_bound=len(old),
                    previous_open_now_bound=len(sources & rows.keys()), added_sites=len(new),
                    sites=len(sites), bound=len(bound), remaining=len(sites - bound),
                    added_pairs=len(added))
    for key, value in expected.items():
        require(graph[key] == value, f'{platform} graph disagrees on {key}')
    diff = graph['differential']
    require((diff['controlled_sites'], diff['recorded_pairs']) == (len(sites), len(pairs)),
            'differential count mismatch')

    def receipt(stem):
        data = read(folder / (stem + '.json'))
        require(data['sha256'] == image and data.get('platform', platform) == platform,
                f'{platform}/{stem} identity mismatch')
        return data

    if platform == 'xbox':
        imports = receipt('imports')['sites']
        providers, guards = (read(folder / (k + '.json')) for k in ('providers', 'guards'))
        require(not providers.keys() & guards.keys(), 'duplicate conditional proof')
        require(set(imports) == {r['site'] for r in before.values() if r['guarded_service']},
                'kernel import mismatch')
        optional = providers.keys() | guards.keys()
        conditional = {r['site'] for r in rows.values() if r['result'] == 'conditional'}
        # A disabled reader method and a working writer method share this PC.
        promoted = optional - conditional
        require(conditional <= optional and promoted <= {'0xeb88e'}, 'missing or extra provider trial')
        if promoted:
            flush = read(folder / 'flush.json')
            require(len(flush) == 3 and
                    {(r['pc'], r['target'], r['kind']) for r in flush} ==
                    {('0xeb88e', dest, 'jump') for dest in ('0x399d0', '0xeb8a0', '0xe23e0')},
                    'missing PNG writer method')
            require({(a,b) for a,b in added if a == 0xeb88e} ==
                    {(0xeb88e, address(r['target'])) for r in flush}, 'PNG writer edge mismatch')
            require(rows[0xeb88e]['result'] == 'in_image' and
                    rows[0xeb88e]['evidence'] == 'xbox/observations.json', 'PNG review')
        for pc, trial in imports.items():
            row = rows[address(pc)]
            require(row['result'] == 'kernel' and row['target'] == trial['target'] and
                    before[address(pc)]['guarded_service'] == trial['service'], pc)
        for pc in conditional:
            expected_file = 'xbox/providers.json' if pc in providers else 'xbox/guards.json'
            require(rows[address(pc)]['evidence'] == expected_file, pc)
        # Sampling the runtime registrars establishes slot values, never an edge.
        fields = receipt('hardware/l4-fields')
        groups = {'SDL video', 'SDL mouse', 'SDL_SetEventFilter', 'USB callback registrar',
                  'exit array', 'cleanup array', 'signal setter', 'USB class registrar'}
        sampled = {address(pc) for pc, r in providers.items() if r['via'] in groups}
        require(len(sampled) == fields['sites'] and not sampled & bound,
                'sampled provider sites and bound sites overlap or changed')
        play = [r for r in fields['observations'] if r['state'] == '0x211390']
        require(play and all(r['samples'] > 0 and not r['nonzero'] for r in play),
                'play fields need review')
        observations = read(folder / 'observations.json')
        require({(address(r['pc']), address(r['target']), r['kind']) for r in observations}
                == {(r['site'], r['target'], r['kind']) for r in additions},
                'Xbox manifest and observed transfers differ')
        cold_path = folder / 'cold/receipt.json'
        if cold_path.is_file():
            first = read(cold_path)
            details = xbox_supplement(first, image, sites, pairs, imports)
            variants = {"first_clear": details["cold"]}
            union = {tuple(row) for row in first["cold_pairs"]}
            for name in ("vulkan", "media"):
                variant = cold_path.with_name(name + ".json")
                if not variant.is_file():
                    continue
                data = read(variant)
                check = xbox_supplement(data, image, sites, pairs, imports)
                require({tuple(r) for r in data["selector_pairs"]} ==
                        {tuple(r) for r in first["selector_pairs"]}, "selector mismatch")
                require(data["release_unchanged"] and data["gameplay"] is False and
                        data["stop_pc"] == "0x10ab50" and data["scanouts"], "missing vblank")
                variants[name] = check["cold"]
                union.update(tuple(row) for row in data["cold_pairs"])
            if len(variants)>1:
                totals = dict(first, cold_pairs=[list(x) for x in sorted(union)],
                              transfers=len(union))
                details = xbox_supplement(totals, image, sites, pairs, imports)
                details["profiles"] = variants
            if supplemental is not None:
                supplemental['xbox'] = details
    elif platform == 'ps2':
        trials = receipt('callers')
        with (root.parent / 'gaps/ps2/sites.csv').open(newline='') as stream:
            original = by_pc(list(csv.DictReader(stream)))
        require(rows.keys() == original.keys() == {address(p) for p in trials['sites']}
                and trials['game_targets_added'] == 0, 'PS2 provider mismatch')
        for pc, row in rows.items():
            trial = trials['sites'][row['site']]
            caller = original[pc]['classification'] == 'caller_supplied'
            require(row['result'] == ('caller' if caller else 'conditional')
                    and trial['operand'] == original[pc]['callback'] and 'target' not in trial,
                    row['site'])
    else:
        if additions:
            cold = read(folder / 'cold.json')
            require(cold.get('original_sha256', cold.get('sha256')) == image, 'cold image')
            witnessed = {(address(r['site']), address(r['target']), r['link'])
                         for r in cold['transfers'] if r['count'] > 0}
            require(all((r['site'], r['target'], r['kind'] == 'call') in witnessed
                        for r in additions), 'missing cold transfer')
            # In addition to DOL pairs, each title enters physical mode and
            # returns from an auxiliary physical PC outside the image graph.
            physical = ({(0x8000a42c, 0xa430), (0xa500, 0x8000a808)}
                        if platform == 'gamecube' else
                        {(0x8000c92c, 0xc930), (0xca5c, 0x8000cd74)})
            require(len(witnessed) == len(cold['transfers']) and
                    {(a, b) for a, b, _ in witnessed} - pairs == physical,
                    'unreported cold transition')
            for a, _, link in witnessed:
                expected_link = a in before and before[a]['instruction'] == 'bctrl'
                require(link is expected_link, f'unexpected link behavior at {a:#x}')
        checks = by_pc(receipt('checks')['sites'])
        paths = by_pc(receipt('paths')['sites'])
        branches = receipt('branches')['destinations']
        require(checks.keys() == paths.keys() == rows.keys(), 'PPC evidence mismatch')
        for pc, row in rows.items():
            check, trial = checks[pc], paths[pc]
            kind = check['kind']
            result = {'physical': 'physical', 'external': 'loader'}.get(kind, 'conditional')
            require(trial['test'] == kind and row['result'] == result, row['site'])
            if result == 'conditional':
                require(not trial['transfers'], row['site'])
                require(set(trial['guards']) == set(check.get('guards', [])), row['site'])
                for guard, outcomes in trial['guards'].items():
                    require(outcomes and set(outcomes) == set(branches[guard])
                            and all(n > 0 for n in outcomes.values()), guard)
            else:
                require(row['target'] == check['target'] and
                        trial['transfers'] == {row['target']: 1}, row['site'])

    counts = Counter(r['result'] for r in rows.values())
    external = counts['physical'] + counts['loader'] + counts['kernel']
    require(len(sites - bound) == external + counts['conditional'] + counts['caller'],
            'unaccounted instruction')
    return dict(sites=len(sites), in_image=len(bound), in_image_pairs=len(pairs),
                new_sites=len(new), extended_sites=len(old & sources),
                external=external, conditional=counts['conditional'], caller=counts['caller'],
                without_image_target=len(sites - bound))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', choices=(*join.PLATFORMS, 'all'))
    name = parser.parse_args().platform
    extra = {}
    results = {p: recount(p, supplemental=extra) for p in join.PLATFORMS if name in (p, 'all')}
    totals = {k: sum(r[k] for r in results.values()) for k in next(iter(results.values()))}
    print(json.dumps(dict(platforms=results, totals=totals, supplemental=extra), indent=2))

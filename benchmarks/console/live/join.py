"""Verify a platform review or all four reviews against the frozen site ledger.

This is an offline consistency check. It does not execute evidence files,
edit bindings or establish that a recorded target occurs during gameplay.
"""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re

LIVE = Path(__file__).resolve().parent
PLATFORMS = ("gamecube", "wii", "ps2", "xbox")
TARGETED = ("in_image", "kernel", "physical", "loader")
RESULTS = TARGETED + ("conditional", "caller", "scratch")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def address(value, edge=False):
    if edge and type(value) is int:
        require(0 < value <= 0xffffffff, f"invalid edge address {value}")
        return value
    require(isinstance(value, str) and re.fullmatch(r"0[xX][a-fA-F0-9]{1,8}", value)
            and int(value, 16), f"expected a nonzero 32-bit hex address, got {value!r}")
    return int(value, 16)


def local_file(root, name):
    require(isinstance(name, str) and name, f"missing file path {name!r}")
    item = Path(name)
    require(not item.is_absolute() and ".." not in item.parts, f"invalid relative path {name}")
    path = (root / item).resolve(strict=True)
    require(path.is_relative_to(root) and path.is_file(), f"expected a file under live/ at {name}")
    return path


def read_rows(root, name, key, platform, digest):
    data = json.loads(local_file(root, name).read_bytes())
    require(isinstance(data, dict) and data.get("platform") == platform, f"{name} platform mismatch")
    require(data.get("sha256") == digest, f"{name} image mismatch")
    rows = data.get(key)
    require(isinstance(rows, list) and all(isinstance(v, dict) for v in rows), f"{name} invalid {key}")
    return rows


def review(root, platform, pin, ledger):
    digest = pin["image"]
    require(re.fullmatch("[0-9a-f]{64}", digest), f"{platform} invalid pinned digest")
    expected = {}
    for row in ledger:
        if row["platform"] != platform:
            continue
        pc = address(row["site"])
        require(pc not in expected, f"{platform} duplicate ledger site {pc:#x}")
        expected[pc] = row
    require(expected, f"{platform} empty ledger")
    if "all_missing_pcs" in pin:
        require(sorted(expected) == sorted(map(address, pin["all_missing_pcs"])),
                f"{platform} ledger disagrees with checks.json")

    counts, seen, pairs = Counter(), set(), set()
    for row in read_rows(root, f"{platform}/review.json", "sites", platform, digest):
        site = address(row.get("site"))
        label = f"{platform} {site:#x}"
        require(site in expected, f"{label} unexpected site")
        require(site not in seen, f"{label} duplicate site")
        seen.add(site)
        result = row.get("result")
        require(result in RESULTS, f"{label} unknown result {result!r}")
        local_file(root, row.get("evidence"))
        require(("target" in row) == (result in TARGETED), f"{label} incorrect target field")
        if result in TARGETED:
            target = address(row["target"])
            if result == "in_image":
                pairs.add((site, target))
        counts[result] += 1
    missing = sorted(expected.keys() - seen)
    require(not missing, f"{platform} missing sites {list(map(hex, missing))}")
    extra = json.loads((root/platform/"review.json").read_bytes()).get("additional", [])
    extra_sites = set()
    bound_sites = {site for site, _ in pairs}
    for edge in extra:
        site, target = address(edge["site"]), address(edge["target"])
        require(site not in seen or site in bound_sites, "extra target at unresolved site")
        require((site, target) not in pairs, "duplicate additional edge")
        require(edge["result"]=="in_image", "only observed follow-up edges are supported")
        local_file(root, edge["evidence"])
        if site not in seen:
            extra_sites.add(site)
        pairs.add((site,target))
    if extra_sites:
        counts["additional_sites"] = len(extra_sites)
    if pairs:
        edges = read_rows(root, f"{platform}/{platform}.json", "edges", platform, digest)
        available = {(address(e.get("site"), True), address(e.get("target"), True)) for e in edges}
        unmatched = [(hex(a), hex(b)) for a, b in sorted(pairs ^ available)]
        require(not unmatched, f"{platform} unconfirmed site and target pairs {unmatched}")
    return {"sites": len(seen), **{k: counts[k] for k in (*RESULTS,"additional_sites")}}


def verify(platform, root=LIVE):
    require(platform == "all" or platform in PLATFORMS, f"unknown platform {platform}")
    root = root.resolve(strict=True)
    finish = root.parent / "finish"
    pins = json.loads((finish / "checks.json").read_bytes())
    with (finish / "remaining.csv").open(newline="", encoding="utf-8") as stream:
        ledger = list(csv.DictReader(stream))
    require(all(row["platform"] in PLATFORMS for row in ledger), "unknown ledger platform")
    selection = PLATFORMS if platform == "all" else (platform,)
    reports = {p: review(root, p, pins[p], ledger) for p in selection}
    return {"platforms": reports, "totals": {k: sum(r[k] for r in reports.values())
                                             for k in ("sites", *RESULTS, "additional_sites")}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=(*PLATFORMS, "all"))
    try:
        print(json.dumps(verify(parser.parse_args().platform), indent=2))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, csv.Error) as exc:
        parser.error(str(exc))

"""Verify every row in the 23-routine source-known regression set."""
from pathlib import Path
import argparse
import json


def verify(power, ps2, xbox):
    base=Path(__file__).resolve().parents[1]
    expected=json.loads((base/"closure/source-checks.json").read_text())
    data={k:[] for k in expected}
    for line in power.read_text().splitlines():
        row=json.loads(line)
        data[row["platform"]].append(row)
    for row in json.loads(ps2.read_text())["functions"]:
        if row["mismatches"] or row["faults"]:
            raise ValueError(row["name"])
        data["ps2"].append(dict(row,passed=row["cases"],routine=row["name"]))
    for row in json.loads(xbox.read_text())["rows"]:
        data["xbox"].append(dict(row,passed=row["cases"],entry=row["pc"],routine=row["function"]))
    result={}
    for k in expected:
        total=0
        for row,reference in zip(data[k],expected[k],strict=True):
            for field,value in reference.items():
                if row[field]!=value:
                    raise ValueError((k,reference["routine"],field))
            total+=row["passed"]
        result[k]=dict(routines=len(expected[k]),passed=total)
    return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("power","ps2","xbox"):
        parser.add_argument(name,type=Path)
    print(json.dumps(verify(**vars(parser.parse_args())),indent=2))

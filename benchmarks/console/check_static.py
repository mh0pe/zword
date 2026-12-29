"""Verify the shared graph's static subset by compiling each entry independently."""
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from pathlib import Path
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

from corpus import FILES


def verify(binary, image, kind, address):
    run = subprocess.run([binary,kind,image,address,"--limit","65536","--strict"],
                         capture_output=True,text=True,timeout=90)
    meta = json.loads(run.stderr.splitlines()[0])
    if run.returncode or meta["coverage"] != "static":
        raise RuntimeError(f"{kind} {address} failed strict translation")
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td)/"routine.o"
        subprocess.run([os.environ.get("CC","cc"),"-x","c","-std=c11","-O0","-ffp-contract=off",
                        "-c","-o",obj,"-"],input=run.stdout,text=True,check=True,timeout=120)
        if not obj.stat().st_size:
            raise RuntimeError(f"{kind} {address} produced no object")
    return [kind,address,"compiled",meta["instruction_nodes"],hashlib.sha256(run.stdout.encode()).hexdigest()]


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("binary",type=Path)
    cli.add_argument("fixtures",type=Path)
    cli.add_argument("corpus",type=Path)
    cli.add_argument("bounded",type=Path,help="full coverage_sample.py JSON at limit 512")
    cli.add_argument("-j",type=int,default=5)
    args = cli.parse_args()
    data = json.loads(args.bounded.read_text())
    pending = []
    counts = Counter()
    for k, file in FILES.items():
        image = args.fixtures/file
        if hashlib.sha256(image.read_bytes()).hexdigest() != data[k]["sha256"]:
            raise ValueError(f"{k} image mismatch")
        graph = json.loads((args.corpus/(k+".graph")).read_text())
        if graph["gaps"]:
            raise ValueError(f"{k} has incomplete coverage")
        entries = data[k]["entries"]
        if len(entries) != data[k]["population"]:
            raise ValueError("run coverage_sample.py on the full population")
        for row in entries:
            address = row["address"]
            closed = not graph["entries"][str(int(address,16))]
            if row["state"] == "compiled":
                if not closed:
                    raise ValueError(f"{k} {address} shared graph regression")
                counts[k] += 1
            elif closed:
                pending.append((args.binary.resolve(),image,k,address))
    with ThreadPoolExecutor(args.j) as pool:
        for record in pool.map(lambda row: verify(*row),pending):
            counts[record[0]] += 1
            print(json.dumps(record),flush=True)
    print(json.dumps(dict(counts)),file=sys.stderr)


if __name__ == "__main__":
    main()

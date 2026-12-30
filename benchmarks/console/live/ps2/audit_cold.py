"""Bind enabled-path callback evidence to the full-ELF PS2 module."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def digest(report):
    return hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def check(here, results, sha):
    data = {}
    for name in ('callers','reader','decode'):
        old = json.loads((here/(name+'.json')).read_text())
        new = json.loads((results/(name+'.json')).read_text())
        if new.pop('module') != sha:
            raise ValueError(f'{name} executed a different generated module')
        old.pop('module')
        if new!=old:
            raise ValueError(f'{name} outputs differ after changing EE arithmetic')
        data[name] = digest(new)
    return data


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('module',type=Path)
    parser.add_argument('--results',type=Path,default=Path.cwd())
    parser.add_argument('--prior',type=Path,default=HERE)
    args=parser.parse_args()
    sha=hashlib.sha256((args.module/'guest.so').read_bytes()).hexdigest()
    print(json.dumps(dict(module=sha, checks=check(args.prior,args.results,sha)),indent=2))

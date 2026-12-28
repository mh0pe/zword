"""Stage exactly the transitively imported upstream sources in a disposable directory."""
import hashlib
import pathlib
import shutil
import sys
import urllib.request

MODULES = {
    ("lean-native", "9d91d4a3ccfbee0b15dda9d55bc1cd2968b090ea"): {
        "LeanNative/IR/LNIR0.lean": "b3c62a496ce996eb21a69533e20c4a020f9baacb00282de27499ff1b337b4e8a",
        "LeanNative/IR/Types.lean": "3cc5761ecd60ce6296665e97130f97a34c423d63a13efc3b334020b6f8e6d887",
        "LeanNative/Transform/WordPeephole.lean": "2212f79e117f2894d73944f46ff69edc7b6b43fceff3ce9f696491330bbed9a5",
    },
    ("lean-sys", "077775ba387f1eeb2976cb8763b4633b8d5ce313"): {
        "LeanSys/Spec.lean": "4bf804f35dcfc8d38770a0abbb6b332b5a6d708d42cd9dc3989fa9d83b943e5e",
        "LeanSys/Posix.lean": "35aacd3f54a985e2365de92eea17d167a2945538c0533cebf2a44338936ce2d8",
        "LeanSys/Par.lean": "eaedb6e6da6f61eba648dd7b02b33d8212cd87fcd6fb31c78b00bbba3f0f9820",
    },
}

if __name__ == "__main__":
    root = pathlib.Path(sys.argv[1]).resolve()
    root.mkdir(exist_ok=True, parents=True)
    for (repo, sha), files in MODULES.items():
        for name, digest in files.items():
            url = f"https://raw.githubusercontent.com/lfglabs-dev/{repo}/{sha}/{name}"
            dest = root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            data = dest.read_bytes() if dest.exists() else urllib.request.urlopen(url, timeout=45).read()
            if hashlib.sha256(data).hexdigest() != digest:
                raise SystemExit(f"Integrity check failed for {name}")
            if not dest.exists():
                dest.write_bytes(data)
    for name in ("lakefile.toml", "lean-toolchain", "Audit.lean", "Axioms.lean"):
        src = pathlib.Path(__file__).resolve().parent / name
        if src != root / name:
            shutil.copyfile(src, root / name)

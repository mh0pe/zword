#!/usr/bin/env python3
"""Build a Linux x86-64 sweep CLI with mimalloc and profile-guided optimization."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from compare_native import digest, version_info
from replay import run

ROOT = Path(__file__).resolve().parents[2]
TARGET = "x86_64-unknown-linux-gnu"


# LLVM 22 can spend the entire profile-use build in global value numbering.
# Keep these compiler-specific settings opt-in and out of ordinary releases.
PGO_O2_FLAGS = (
    "-Cllvm-args=-hot-callsite-threshold=225",
    "-Cllvm-args=-locally-hot-callsite-threshold=225",
    "-Cllvm-args=-enable-pre=false",
    "-Cllvm-args=-enable-gvn-memdep=false",
    "-Cllvm-args=-disable-memop-opt",
    "-Cllvm-args=-unroll-threshold=0",
    "-Cllvm-args=-inline-threshold=110",
)


def cli(work, stage):
    return work / stage / TARGET / "release" / "zword"


def build(work, jobs, stage, native_sha256=False, thin_lto=False, async_export=False,
          pgo_o2=False, cpu_target=None, simd_rows=False):
    if stage == "instrumented":
        flag = "generate=" + str(work / "raw")
    elif stage == "optimized":
        flag = "use=" + str(work / "models/sweep.profdata")
    else:
        raise ValueError(stage)
    features = "mimalloc,native-sha256" if native_sha256 else "mimalloc"
    if async_export:
        features += ",async-export"
    if simd_rows:
        features += ",base64-simd"
    env = dict(os.environ, RUSTFLAGS="-Cprofile-" + flag)
    if cpu_target:
        env["RUSTFLAGS"] += " -Ctarget-cpu=" + cpu_target
    if thin_lto and stage == "optimized":
        env["CARGO_PROFILE_RELEASE_LTO"] = "thin"
    if pgo_o2 and stage == "optimized":
        env.update(CARGO_PROFILE_RELEASE_OPT_LEVEL="2", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="32")
        env["RUSTFLAGS"] = " ".join([env["RUSTFLAGS"], *PGO_O2_FLAGS])
    subprocess.run(["cargo", "build", "--offline", "--locked", "--release", "--features",
                    features, "--bin", "zword", "--target", TARGET,
                    "--target-dir", work / stage, "--message-format", "short", "-j", str(jobs)],
                   cwd=ROOT, env=env, check=True)


def train(work, paths, workers):
    before = os.environ.copy()
    records = []
    try:
        os.environ["LLVM_PROFILE_FILE"] = str(work / "raw/%m-%p.profraw")
        for path in paths:
            row = dict(path=path.resolve(strict=True), label=path.name, sha256=digest(path))
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                result = run(cli(work, "instrumented"), row, Path(tmp), workers, False)
            if not result["output"]["rows"]:
                raise ValueError(f"no training rows for {path.name}")
            records.append({k: result[k] for k in ("label", "sha256", "output")})
    finally:
        for key in ("LLVM_PROFILE_FILE", "ZWORD_STATE_DIR", "ZWORD_IO_STATS"):
            if key in before:
                os.environ[key] = before[key]
            else:
                os.environ.pop(key, None)
    return records


def corpus():
    fixtures = ROOT / "tests/fixtures/elf_exceptions"
    return [*(Path("/usr/bin") / name for name in ("ls", "sed", "gzip", "tar")),
            fixtures / "pads-aarch64.elf", fixtures / "pads-mips.elf"]


def tools():
    compiler = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=ROOT, text=True).strip()
    merger = Path(sysroot) / "lib/rustlib" / TARGET / "bin/llvm-profdata"
    if "host: " + TARGET not in compiler.splitlines() or not merger.is_file():
        raise RuntimeError(f"expected native {TARGET} Rust with llvm-tools-preview")
    if any(key in os.environ for key in ("CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS")):
        raise RuntimeError("unset custom compiler flags before building")
    return compiler, merger


def finish(work, jobs, workers, native_sha256=False, thin_lto=False, async_export=False,
           pgo_o2=False, cpu_target=None, simd_rows=False):
    compiler, merger = tools()
    records = train(work, corpus(), workers)
    model = work / "models/sweep.profdata"
    subprocess.run([merger, "merge", "-o", model, work / "raw"], check=True)
    report = dict(compiler=compiler, workers=workers, inputs=records, profile=digest(model))
    build(work, jobs, "optimized", native_sha256, thin_lto, async_export, pgo_o2,
          cpu_target, simd_rows)
    result = cli(work, "optimized")
    report["build"] = version_info(result)
    if pgo_o2:
        report["profile_use_options"] = dict(opt_level=2, codegen_units=32, flags=PGO_O2_FLAGS)
    report["cpu_target"] = cpu_target
    report["simd_rows"] = simd_rows
    report["async_export"] = async_export
    report["release_lto"] = "thin" if thin_lto else os.environ.get("CARGO_PROFILE_RELEASE_LTO", "profile default")
    report["native_sha256"] = native_sha256
    report["hash_info"] = json.loads(subprocess.check_output([result, "hash-info"]))
    (work / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
    print(result, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="new build directory, outside the checkout")
    parser.add_argument("-j", "--jobs", type=int, default=4)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--native-sha256", action="store_true",
                        help="enable CPU-dispatched ring SHA-256 for native sweep data")
    parser.add_argument("--thin-lto", action="store_true",
                        help="use cross-crate ThinLTO for the profile-use binary")
    parser.add_argument("--pgo-o2", action="store_true",
                        help="use opt-level 2, 32 codegen units and limited LLVM 22 transforms "
                             "in the profile-use pass only")
    parser.add_argument("--async-export", action="store_true",
                        help="include runtime-probed io_uring TSV writes in both builds")
    parser.add_argument("--cpu-target", choices=["native", "x86-64-v3", "x86-64-v4"],
                        help="specialize both PGO passes, only on compatible build and run hosts")
    parser.add_argument("--simd-rows", action="store_true",
                        help="enable runtime-dispatched Base64 for fresh rows in both passes")
    args = parser.parse_args()
    work = args.work.resolve()
    if args.jobs < 1 or args.workers < 1 or work.is_relative_to(ROOT):
        parser.error("use positive counts and a new external work directory")
    if any(c.isspace() or c == "%" for c in str(work)):
        parser.error("choose a path without spaces or profile substitutions")
    tools()
    for path in corpus():
        if not path.is_file():
            parser.error(f"missing {path}")
    os.umask(0o077)
    work.mkdir(parents=True)
    (work / "raw").mkdir()
    (work / "models").mkdir()
    build(work, args.jobs, "instrumented", args.native_sha256, async_export=args.async_export,
          cpu_target=args.cpu_target, simd_rows=args.simd_rows)
    finish(work, args.jobs, args.workers, args.native_sha256, args.thin_lto, args.async_export,
           args.pgo_o2, args.cpu_target, args.simd_rows)


if __name__ == "__main__":
    main()

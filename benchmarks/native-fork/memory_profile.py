"""Run one pinned Linux command, then a separate synthetic memory benchmark.

    python3 memory_profile.py --cpu 1 --output new.json -- COMMAND [ARGS ...]

Without --output the report goes to stdout and command output goes to stderr.
Only preflight probes use a dummy command. The target is never retried. No
privileges or perf settings are changed. Use a quiet machine for host counters.
"""
import argparse
import json
import math
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys
import tempfile
import time


EVENTS = ("cycles", "instructions", "cache-references", "cache-misses", "LLC-load-misses")
UNITS = {"B": 1, "Bytes": 1, "bytes": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3}


def dram_events(root=Path("/sys/bus/event_source/devices")):
    # Select one family of named aliases. Summing CAS and free-running events
    # together can count the same traffic twice. Never guess a raw event ID.
    devices = sorted(p for p in root.glob("*")
                     if p.name.startswith(("uncore_imc", "amd_umc", "amd_df", "arm_dmc")))
    for read, write in (("cas_count_read", "cas_count_write"), ("data_read", "data_write"),
                        ("data_reads", "data_writes"), ("dram_read", "dram_write")):
        names = {f"{p.name}/{name}/": direction
                 for p in devices
                 if all((p / "events" / n).is_file() for n in (read, write))
                 for name, direction in ((read, "read"), (write, "write"))}
        if names:
            return names
    return {}


def perf_args(perf, path, events, system=False):
    return [perf, "stat", *(["-a"] if system else []), "--no-big-num", "-x", ";",
            "-o", str(path), "-e", ",".join(events), "--"]


def samples(path):
    """Read perf stat -x output. Missing, invalid and unscheduled are never zero."""
    if not path.is_file():
        return {}
    result = {}
    for line in path.read_text(errors="replace").splitlines():
        fields = [s.strip() for s in line.split(";")]
        if len(fields) < 5:
            continue
        try:
            value = float(fields[0].replace(",", "."))
            pct = float(fields[4].rstrip("%").replace(",", "."))
        except ValueError:
            continue
        if not (math.isfinite(value) and value >= 0 and 0 < pct <= 100):
            continue
        name = fields[2].split(":")[0]
        # Hybrid x86 systems may report cpu_core/cycles/ or cpu_atom/cycles/.
        if name.startswith(("cpu_core/", "cpu_atom/")):
            name = name.split("/")[1]
        result[name] = dict(value=value, unit=fields[1], running_pct=pct)
    return result


def preflight(prefix, path):
    try:
        p = subprocess.run([*prefix, sys.executable, "-c", "pass"], timeout=5,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return samples(path) if p.returncode == 0 else {}


def bandwidth(values, names):
    """Require explicit byte units for every selected controller and a time base."""
    elapsed = values.get("duration_time", {})
    if elapsed.get("unit") != "ns" or not elapsed.get("value") or not names:
        return None
    total = {"read": 0, "write": 0}
    for name, direction in names.items():
        sample = values.get(name, {})
        if sample.get("unit") not in UNITS:
            return None
        total[direction] += sample["value"] * UNITS[sample["unit"]]
    seconds = elapsed["value"] * 1e-9
    return dict(elapsed_s=seconds, read_GiB_s=total["read"] / seconds / 1024**3,
                write_GiB_s=total["write"] / seconds / 1024**3)


def profile(cpu, command, folder, stdout):
    perf = shutil.which("perf")
    proc_log, host_log = folder / "proc", folder / "host"
    names = dram_events() if perf else {}
    prefix = []
    if perf:
        # One unrecognised event can prevent perf from launching its child.
        available = [e for e in EVENTS
                     if e in preflight(perf_args(perf, proc_log, [e]), proc_log)]
        if available:
            prefix = perf_args(perf, proc_log, available)
            if not preflight(prefix, proc_log):
                prefix = []
        if names:
            host = perf_args(perf, host_log, [*names, "duration_time"], system=True)
            if bandwidth(preflight(host, host_log), names):
                prefix = host + prefix
        for path in (proc_log, host_log):
            path.unlink(missing_ok=True)

    start = time.monotonic()
    try:
        code = subprocess.run([*prefix, *command], stdout=stdout).returncode
    except OSError as error:
        print(error, file=sys.stderr)
        code = 127 if isinstance(error, FileNotFoundError) else 126
    wall = time.monotonic() - start
    values = {k: v for k, v in samples(proc_log).items() if k in EVENTS}
    missing = [e for e in EVENTS if e not in values]
    reason = "perf not installed" if not perf else "PMU unavailable, denied or not counted"
    proc = dict(status="unsupported" if not values else "partial" if missing else "measured",
                counters=values, unsupported=missing)
    if missing:
        proc["reason"] = reason
    dram = dict(scope="host-wide during command, including other processes and perf")
    host_values = samples(host_log)
    rates = bandwidth(host_values, names)
    if rates:
        dram.update(status="measured", counters=host_values, **rates)
    else:
        dram.update(status="unsupported", reason=reason if not perf or names else
                    "no recognized memory-controller read/write events")
    return dict(cpu=cpu, application=dict(exit_code=code, wall_s_including_perf=wall,
                                          process_pmu=proc), host_dram=dram)


# Two 64 MiB arrays. Fault pages before measurement. A compiler memory barrier
# keeps repeated reads and copies observable without adding a hardware fence.
PROBE = r"""
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static volatile uint64_t sink;
static double now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(2);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

int main(void) {
    const size_t bytes = 64u << 20, count = bytes / sizeof(uint64_t);
    uint64_t *src = malloc(bytes), *dst = malloc(bytes);
    if (!src || !dst) return 1;
    for (size_t i = 0; i < count; ++i) src[i] = i;
    memcpy(dst, src, bytes);
    __asm__ volatile("" ::: "memory");
    for (int sample = 0; sample < 5; ++sample) {
        double start = now();
        for (int pass = 0; pass < 3; ++pass) {
            uint64_t sum = 0;
            for (size_t i = 0; i < count; ++i) sum += src[i];
            sink = sum;
            __asm__ volatile("" ::: "memory");
        }
        double mid = now();
        for (int pass = 0; pass < 3; ++pass) {
            memcpy(dst, src, bytes);
            __asm__ volatile("" ::: "memory");
        }
        double end = now();
        if (sink != (uint64_t)count * (count - 1) / 2 || dst[count - 1] != count - 1)
            return 3;
        printf("read %.9f\ncopy %.9f\n", mid-start, end-mid);
    }
    free(dst);
    // Sattolo shuffle makes one cycle over 64-byte slots. Each load needs the
    // result of its predecessor. Traverse the entire cycle before timing.
    const size_t stride = 64 / sizeof(uint64_t), hops = 1u << 20;
    for (size_t size = 16u << 10; size <= bytes; size *= 4) {
        size_t n = size / 64;
        for (size_t i = 0; i < n; ++i) src[i*stride] = i*stride;
        for (size_t i = n - 1; i; --i) {
            size_t j = rand() % i;
            uint64_t tmp = src[i*stride];
            src[i*stride] = src[j*stride];
            src[j*stride] = tmp;
        }
        size_t index = 0;
        for (size_t k = 0; k < n; ++k) index = src[index];
        if (index) return 4;
        for (int sample = 0; sample < 5; ++sample) {
            double start = now();
            for (size_t k = 0; k < hops; ++k) index = src[index];
            sink = index;
            printf("%zu %.9f\n", size, now()-start);
        }
    }
    free(src);
    return 0;
}
"""


def synthetic(folder):
    info = dict(scope="separate synthetic single-CPU probe, not application or DRAM counters")
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        return dict(**info, status="unsupported", reason="no C compiler")
    exe = folder / "probe"
    try:
        subprocess.run([cc, "-O3", "-std=c11", "-x", "c", "-", "-o", exe], input=PROBE,
                       text=True, check=True, timeout=30)
        run = subprocess.run([exe], stdout=subprocess.PIPE, text=True, check=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as error:
        return dict(**info, status="unsupported", reason=type(error).__name__)
    results = {}
    for line in run.stdout.splitlines():
        name, t = line.split()
        results.setdefault(name, []).append(float(t))
    if any(len(v) != 5 or min(v) <= 0 for v in results.values()):
        return dict(**info, status="unsupported", reason="invalid native samples")
    payload = 3 * 64 / 1024
    return dict(**info, status="measured", statistic="median of 5", buffer_MiB=64,
                read_GiB_s=payload / median(results.pop("read")),
                copy_payload_GiB_s=payload / median(results.pop("copy")),
                dependent_load_ns_by_working_set_bytes={
                    n: median(v) * 1e9 / (1 << 20) for n, v in results.items()})


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpu", type=int, required=True)
    ap.add_argument("--output", type=Path, help="new report file, defaults to stdout")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    if len(args.command) < 2 or args.command[0] != "--":
        ap.error("provide -- COMMAND [ARGS ...]")
    if not hasattr(os, "sched_getaffinity") or args.cpu not in os.sched_getaffinity(0):
        ap.error("select one CPU in the allowed Linux affinity mask")
    os.sched_setaffinity(0, {args.cpu})
    with tempfile.TemporaryDirectory() as folder:
        dest = (open(args.output, "x", opener=lambda path, flags: os.open(path, flags, 0o600))
                if args.output else sys.stdout)
        report = profile(args.cpu, args.command[1:], Path(folder), None if args.output else sys.stderr)
        code = report["application"]["exit_code"]
        report["synthetic"] = (synthetic(Path(folder)) if code == 0 else
                               dict(status="skipped", reason="command failed"))
        print(json.dumps(report, indent=2, allow_nan=False), file=dest, flush=True)
        if args.output:
            dest.close()
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main())

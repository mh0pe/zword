//! Diagnostics only. Collect one record per worker attempt. The measured span
//! starts after image opening and ends before bookkeeping and TSV assembly.
#![allow(unsafe_code)]
use crate::wall::Stage;
use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

#[derive(Default, Copy, Clone)]
struct Counts {
    allocations: u64,
    requested: u64,
    analyze: u32,
    refine: u32,
    ssa: u32,
    simplify: u32,
    layout: u32,
}
thread_local! {
    static COUNTS: Cell<Option<Counts>> = const { Cell::new(None) };
}
#[inline]
fn record(f: impl FnOnce(&mut Counts)) {
    let _ = COUNTS.try_with(|v| {
        if let Some(mut c) = v.get() {
            f(&mut c);
            v.set(Some(c));
        }
    });
}
#[inline]
fn request(n: usize) {
    record(|c| {
        c.allocations = c.allocations.saturating_add(1);
        c.requested = c.requested.saturating_add(n as u64);
    });
}
pub(crate) struct Counting;
// SAFETY: All four methods forward the original layout and pointers verbatim
// to the same allocator. The counters use constant, destructor-free TLS.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        request(l.size());
        // SAFETY: The caller provides a valid layout.
        unsafe { mimalloc::MiMalloc.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        request(l.size());
        // SAFETY: The caller provides a valid layout.
        unsafe { mimalloc::MiMalloc.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        request(n);
        // SAFETY: All allocations use MiMalloc and the input contract is unchanged.
        unsafe { mimalloc::MiMalloc.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: All pointers were originally allocated via MiMalloc.
        unsafe { mimalloc::MiMalloc.dealloc(p, l) }
    }
}
pub(crate) fn stage(s: Stage) {
    match s {
        Stage::Analyze => record(|v| v.analyze = v.analyze.saturating_add(1)),
        Stage::Refine => record(|v| v.refine = v.refine.saturating_add(1)),
        Stage::Ssa => record(|v| v.ssa = v.ssa.saturating_add(1)),
        Stage::Simplify => record(|v| v.simplify = v.simplify.saturating_add(1)),
        Stage::Layout => record(|v| v.layout = v.layout.saturating_add(1)),
        _ => (),
    }
}
#[cfg(target_os = "linux")]
mod clock {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    pub(super) fn cpu() -> Option<u64> {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: t is writable for the duration of this call.
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) } == 0 {
            Some(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
        } else {
            None
        }
    }
    #[cfg(target_endian = "little")]
    fn open() -> Option<OwnedFd> {
        // Linux perf_event_attr v0, PERF_TYPE_HARDWARE / PERF_COUNT_HW_CPU_CYCLES.
        // Count only this thread in user mode. Never change system permissions.
        let mut attr = [0u64; 8];
        attr[0] = 64u64 << 32;
        attr[5] = (1 << 5) | (1 << 6);
        // SAFETY: The 64-byte aligned v0 record remains live until the syscall returns.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                attr.as_ptr(),
                0i32,
                -1i32,
                -1i32,
                8u32,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: A successful perf_event_open returns a fresh owned descriptor.
        Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }
    #[cfg(target_endian = "big")]
    fn open() -> Option<OwnedFd> {
        None
    }
    thread_local! {static PERF:Option<OwnedFd>=open();}
    pub(super) fn cycles() -> Option<u64> {
        PERF.with(|fd| {
            let fd = fd.as_ref()?.as_raw_fd();
            let mut n = 0u64;
            // SAFETY: n has eight bytes of writable storage.
            let len = unsafe { libc::read(fd, (&mut n as *mut u64).cast(), 8) };
            (len == 8).then_some(n)
        })
    }
}
#[cfg(not(target_os = "linux"))]
mod clock {
    pub(super) fn cpu() -> Option<u64> {
        None
    }
    pub(super) fn cycles() -> Option<u64> {
        None
    }
}
struct Trace {
    start: Instant,
    writer: Mutex<Option<BufWriter<File>>>,
    failed: std::sync::atomic::AtomicBool,
}
static TRACE: OnceLock<Trace> = OnceLock::new();
pub(crate) fn abandoned() {
    if let Some(t) = TRACE.get() {
        t.failed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}
pub(crate) fn capture<T>(run: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let Some(path) = std::env::var_os("ZWORD_FUNCTION_PROFILE") else {
        return run();
    };
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut writer = BufWriter::new(opts.open(path)?);
    writeln!(
        writer,
        "index,address,worker,start_ns,elapsed_ns,cpu_ns,user_cycles,allocation_requests,requested_bytes,analyze_entries,refine_entries,ssa_entries,simplify_entries,layout_entries"
    )?;
    TRACE
        .set(Trace {
            start: Instant::now(),
            writer: Mutex::new(Some(writer)),
            failed: false.into(),
        })
        .map_err(|_| anyhow::anyhow!("only one profile per process"))?;
    let result = run();
    let t = TRACE.get().unwrap();
    let mut lock = t.writer.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = lock.take().unwrap();
    let value = result?;
    anyhow::ensure!(
        !t.failed.load(std::sync::atomic::Ordering::SeqCst),
        "incomplete function profile (write failure or abandoned worker)"
    );
    writeln!(out, "# complete")?;
    out.flush()?;
    Ok(value)
}
fn change(start: Option<u64>, end: Option<u64>) -> String {
    start
        .zip(end)
        .and_then(|(a, b)| b.checked_sub(a))
        .map(|n| n.to_string())
        .unwrap_or_default()
}
pub(crate) fn measure<T>(index: usize, address: u64, worker: usize, run: impl FnOnce() -> T) -> T {
    let Some(trace) = TRACE.get() else {
        return run();
    };
    let cycles = clock::cycles();
    let cpu = clock::cpu();
    let start = Instant::now();
    COUNTS.set(Some(Counts::default()));
    let result = run();
    let n = COUNTS.take().unwrap();
    let end = Instant::now();
    let cpu_end = clock::cpu();
    let ticks_end = clock::cycles();
    let cpu = change(cpu, cpu_end);
    let ticks = change(cycles, ticks_end);
    let when = start.duration_since(trace.start).as_nanos();
    let elapsed = end.duration_since(start).as_nanos();
    let mut lock = trace.writer.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(out) = lock.as_mut()
        && writeln!(
            out,
            "{index},0x{address:x},{worker},{when},{elapsed},{cpu},{ticks},{},{},{},{},{},{},{}",
            n.allocations, n.requested, n.analyze, n.refine, n.ssa, n.simplify, n.layout
        )
        .is_err()
    {
        trace
            .failed
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_counters_are_not_zeros() {
        assert_eq!(change(None, Some(4)), "");
        assert_eq!(change(Some(8), Some(4)), "");
        assert_eq!(change(Some(8), Some(17)), "9");
    }
    #[test]
    fn counters_reset_between_functions() {
        COUNTS.set(Some(Counts::default()));
        stage(Stage::Refine);
        stage(Stage::Ssa);
        request(17);
        let n = COUNTS.take().unwrap();
        assert_eq!((n.refine, n.ssa, n.requested), (1, 1, 17));
        stage(Stage::Refine);
        assert!(COUNTS.get().is_none());
    }
}

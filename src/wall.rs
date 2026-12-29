//! Optional monotonic stage transitions for the sweep-export CLI.
//! Each thread has one active stage. Entering a child suspends its parent.
//! The trace contains only relative nanoseconds, stage codes and thread numbers.
use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

macro_rules! stages {
    ($($name:ident),+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        pub(crate) enum Stage { $($name),+ }
        const NAMES: &[&str] = &[$(stringify!($name)),+];
    }
}
stages!(
    Idle,
    Analyze,
    Whole,
    Refine,
    Mips,
    Decompile,
    TypedText,
    Emit,
    Ssa,
    Signature,
    Pack,
    Publish,
    Sync,
    Replay,
    Manifest,
    Lookup,
    Index,
    Inflate,
    Decode,
    Write,
    Sha256,
    GraphStore,
    TextStore,
    ResultPage,
    ResultIndex,
    Prepare,
    Cfg,
    Collect,
    Liveness,
    Rename,
    CallShapes,
    Simplify,
    Propagate,
    DeadCode,
    RecoverCalls,
    ResolveNames,
    Summary,
    InferTypes,
    Layout,
    Print,
    ExportSync,
    ExportWait
);

// The trace dictionary includes the final async stage even on platforms
// without io_uring. Keep the same wire IDs in every feature configuration.
const _: () = assert!(NAMES.len() == Stage::ExportWait as usize + 1);

struct Sink {
    file: BufWriter<File>,
    error: Option<io::Error>,
    sealed: bool,
}
struct Trace {
    start: Instant,
    sink: Mutex<Sink>,
    next: AtomicU64,
}
static TRACE: OnceLock<Trace> = OnceLock::new();
static ACTIVE: AtomicU64 = AtomicU64::new(0);
static ENABLED: AtomicBool = AtomicBool::new(false);
const LIMIT: usize = 8192;
struct Lane {
    id: u64,
    stage: Stage,
    // Two header words followed by transitions.
    bytes: Vec<u8>,
}
thread_local! {
    static LANE: RefCell<Lane> = RefCell::new(Lane {
        id: TRACE.get().unwrap().next.fetch_add(1, Ordering::Relaxed),
        stage: Stage::Idle, bytes: vec![0;16],
    });
}
impl Lane {
    fn set(&mut self, next: Stage, ns: u64) {
        self.stage = next;
        self.bytes
            .extend_from_slice(&((ns << 8) | next as u64).to_le_bytes());
    }
    fn switch(&mut self, next: Stage) {
        let trace = TRACE.get().unwrap();
        self.set(next, trace.start.elapsed().as_nanos() as u64);
        // Emit a complete outer span before returning to its caller. Do not
        // depend on thread-local destructors running before scoped joins.
        if next == Stage::Idle || self.bytes.len() >= 16 + LIMIT * 8 {
            let mut sink = trace.sink.lock().unwrap_or_else(|e| e.into_inner());
            let count = (self.bytes.len() / 8 - 2) as u64;
            self.bytes[..8].copy_from_slice(&self.id.to_le_bytes());
            self.bytes[8..16].copy_from_slice(&count.to_le_bytes());
            if !sink.sealed && sink.error.is_none() {
                sink.error = sink.file.write_all(&self.bytes).err();
            }
            self.bytes.truncate(16);
        }
    }
}

// A guard cannot move to another thread, including during unwinding.
#[must_use]
pub(crate) struct Guard(Option<Stage>, PhantomData<Rc<()>>);
#[inline]
pub(crate) fn enter(stage: Stage) -> Guard {
    #[cfg(feature = "function-profile")]
    crate::function_profile::stage(stage);
    if !ENABLED.load(Ordering::Relaxed) {
        return Guard(None, PhantomData);
    }
    enter_recording(stage)
}

// Keep TLS access, unwinding and the slow path out of the compiler's
// inlining budget for the untraced analysis and digest loops.
#[cold]
#[inline(never)]
fn enter_recording(stage: Stage) -> Guard {
    Guard(
        LANE.with_borrow_mut(|lane| {
            let parent = lane.stage;
            if parent == stage {
                return None;
            }
            if parent == Stage::Idle {
                // A deadline can let the main command finish before a worker.
                // Register even spans too short to fill a packet.
                ACTIVE.fetch_add(1, Ordering::SeqCst);
                if !ENABLED.load(Ordering::SeqCst) {
                    ACTIVE.fetch_sub(1, Ordering::SeqCst);
                    return None;
                }
            }
            lane.switch(stage);
            Some(parent)
        }),
        PhantomData,
    )
}
impl Drop for Guard {
    #[inline]
    fn drop(&mut self) {
        if let Some(parent) = self.0 {
            leave_recording(parent);
        }
    }
}

#[cold]
#[inline(never)]
fn leave_recording(parent: Stage) {
    LANE.with_borrow_mut(|lane| lane.switch(parent));
    if parent == Stage::Idle {
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Time preparation on the command thread, before dispatching any workers.
#[doc(hidden)]
pub fn preparing<T>(run: impl FnOnce() -> T) -> T {
    let _stage = enter(Stage::Prepare);
    run()
}

/// Profile a single sweep-export command. A pre-existing destination is
/// never overwritten. A missing terminator marks an interrupted trace.
#[doc(hidden)]
pub fn capture<T>(run: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    #[cfg(feature = "function-profile")]
    let run = || crate::function_profile::capture(run);
    let Some(path) = std::env::var_os("ZWORD_WALL_TRACE") else {
        return run();
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = BufWriter::with_capacity(256 * 1024, options.open(path)?);
    file.write_all(b"ZWWALL01")?;
    serde_json::to_writer(&mut file, NAMES)?;
    file.write_all(b"\n")?;
    TRACE
        .set(Trace {
            start: Instant::now(),
            sink: Mutex::new(Sink {
                file,
                error: None,
                sealed: false,
            }),
            next: AtomicU64::new(1),
        })
        .map_err(|_| anyhow::anyhow!("one timing trace per process"))?;
    ENABLED.store(true, Ordering::Release);
    let result = run();
    ENABLED.store(false, Ordering::SeqCst);
    let active = ACTIVE.load(Ordering::SeqCst);
    let trace = TRACE.get().unwrap();
    let end = trace.start.elapsed().as_nanos();
    let mut sink = trace.sink.lock().unwrap_or_else(|e| e.into_inner());
    sink.sealed = true;
    if let Some(error) = sink.error.take() {
        return Err(error.into());
    }
    anyhow::ensure!(end < (1u128 << 56) && active == 0, "incomplete wall trace");
    if result.is_err() {
        sink.file.flush()?;
        return result;
    }
    sink.file.write_all(&0u64.to_le_bytes())?;
    sink.file.write_all(&1u64.to_le_bytes())?;
    sink.file.write_all(&((end as u64) << 8).to_le_bytes())?;
    sink.file.flush()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stages_round_trip_without_payloads() {
        let mut lane = Lane {
            id: 1,
            stage: Stage::Idle,
            bytes: vec![0; 16],
        };
        for (n, stage) in [
            (3, Stage::Analyze),
            (17, Stage::Refine),
            (33, Stage::Analyze),
            (44, Stage::Idle),
        ] {
            lane.set(stage, n);
        }
        let decoded: Vec<_> = lane.bytes[16..]
            .chunks_exact(8)
            .map(|b| {
                let n = u64::from_le_bytes(b.try_into().unwrap());
                (n >> 8, NAMES[(n & 255) as usize])
            })
            .collect();
        assert_eq!(
            decoded,
            [
                (3, "Analyze"),
                (17, "Refine"),
                (33, "Analyze"),
                (44, "Idle")
            ]
        );
    }
}

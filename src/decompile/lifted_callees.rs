//! The code of called functions, lifted once for all questions about them.
//!
//! What a function leaves in its result registers, what it does with X8, with
//! the vector registers and with the registers beside its arguments are
//! questions of their own, and callers ask several of them about the same
//! function, one after the other. Each reads the graph the plan's analyzer
//! makes and the lift the function's own text has.

use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;

use super::profile::SemanticProfile;
use super::recent::{Recent, SharedReads};
use crate::analysis::limit_use::{self, LimitUse};
use crate::analysis::{
    AnalysisProfile, AnalysisStatus, Block, CalleeCode, FunctionGraph, InstructionRecord, Limits,
};
use crate::arm32::ArmMode;
use crate::image::Image;
use crate::ir::{Effect, FunctionIr, InstructionIr, IrBlock, Value};

// Retain 1 MiB per reader, or 16 MiB in a sweep's shared reader.
// Each shard keeps the same 512 KiB entry ceiling. These are estimates
// of live values, excluding active borrowers that outlive eviction.
const SWEEP_SHARDS: usize = 16;
const SHARD_BYTES: usize = 1 << 20;
type Key = (Function, Option<Limits>);
type Shard = Recent<Key, Lifted>;

/// A function, the instruction set it is read in where the caller names it,
/// and the analyzer.
type Function = (u64, Option<ArmMode>, AnalysisProfile);

/// One function, lifted.
pub(super) struct Lifted {
    code: CalleeCode,
    /// The profile it was lifted under.
    pub(super) profile: &'static SemanticProfile,
    pub(super) ir: FunctionIr,
    used: LimitUse,
}

impl Lifted {
    pub(super) fn graph(&self) -> &FunctionGraph {
        self.code.to_lift()
    }

    /// Whether the graph is complete.
    pub(super) fn whole(&self) -> bool {
        self.graph().status == AnalysisStatus::Complete
    }

    /// Whether the traversal stopped at its limits.
    pub(super) fn stopped(&self) -> bool {
        self.used.stopped()
    }

    fn new(image: &Image, (entry, mode, analysis): Function, limits: Limits) -> Option<Self> {
        let (code, used) = limit_use::track(limits, || {
            // ARM32 graphs have no shorter form.
            if mode.is_none() {
                return crate::analysis::analyze_callee_code(image, entry, limits, analysis);
            }
            crate::analysis::analyze_function_with_profile(image, entry, limits, analysis, mode)
                .map(CalleeCode::from)
        });
        let code = code.ok()?;
        let graph = code.to_lift();
        let profile = super::profile::for_graph(super::profile::current(), graph);
        let ir = crate::ir::lift_function_for_profile(graph, profile);
        Some(Self {
            code,
            profile,
            ir,
            used,
        })
    }

    /// About what it takes: the values behind an effect are not counted one by
    /// one.
    fn bytes(&self) -> usize {
        const VALUES: usize = 2 * (size_of::<Value>() + size_of::<usize>());
        let graph = self.graph();
        let records = graph.blocks.iter().flat_map(|block| &block.instructions);
        let tables = records.clone().filter_map(|record| {
            let table = record.jump_table.as_ref()?;
            Some(size_of_val(&**table) + size_of_val(&table.entries[..]))
        });
        let lifted = self.ir.blocks.iter().flat_map(|block| &block.instructions);
        let effects: usize = lifted.clone().map(|lifted| lifted.effects.len()).sum();
        size_of::<Self>()
            + graph.blocks.len() * (size_of::<Block>() + size_of::<IrBlock>())
            + records.count() * size_of::<InstructionRecord>()
            + tables.sum::<usize>()
            + graph.warnings.iter().map(String::capacity).sum::<usize>()
            + lifted.count() * size_of::<InstructionIr>()
            + effects * (size_of::<Effect>() + VALUES)
    }
}

/// The functions lifted last.
pub(crate) struct LiftedCallees {
    /// By the limits, or without them where every traversal ended before it
    /// came to them.
    recent: Box<[Shard]>,
    placement: RandomState,
    in_progress: Option<SharedReads<(Function, Limits)>>,
}

impl Default for LiftedCallees {
    fn default() -> Self {
        Self::with_shards::<1>()
    }
}

impl LiftedCallees {
    pub(super) fn for_shared_sweep() -> Self {
        Self::with_shards::<SWEEP_SHARDS>()
    }

    fn with_shards<const N: usize>() -> Self {
        let shards: [Shard; N] = std::array::from_fn(|_| Recent::new(SHARD_BYTES));
        Self {
            recent: Box::new(shards),
            placement: RandomState::new(),
            in_progress: (N > 1).then(SharedReads::new),
        }
    }

    // Use the full key for placement as well as for lookup. A reusable
    // graph and one clipped under specific limits may live in different shards.
    fn shard(&self, key: &Key) -> &Shard {
        if self.recent.len() == 1 {
            return &self.recent[0];
        }
        &self.recent[self.placement.hash_one(key) as usize % self.recent.len()]
    }

    /// The function at `entry` as `analysis` reads it within `limits`. `None`
    /// where it cannot be read.
    pub(super) fn read(
        &self,
        image: &Image,
        entry: u64,
        mode: Option<ArmMode>,
        limits: Limits,
        analysis: AnalysisProfile,
    ) -> Option<Arc<Lifted>> {
        let function = (entry, mode, analysis);
        let reusable = (function, None);
        let bounded = (function, Some(limits));
        // Only identical requests wait together. Reuse at other limits is
        // still decided by the proof recorded by the finished traversal.
        SharedReads::read(
            self.in_progress.as_ref(),
            (function, limits),
            || {
                self.shard(&reusable)
                    .get(&reusable)
                    .filter(|known| known.used.same_under(limits))
                    .or_else(|| self.shard(&bounded).get(&bounded))
                    .map(Some)
            },
            || {
                let read = Arc::new(Lifted::new(image, function, limits)?);
                // What a failed read of the file or a cancellation cut short is not
                // kept.
                if image.capture_failure().is_none() && !super::cancel::requested() {
                    let key = if read.used.same_under(limits) && !read.stopped() {
                        reusable
                    } else {
                        bounded
                    };
                    self.shard(&key).insert(key, read.clone(), read.bytes());
                }
                Some(read)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_shared_sweeps_expand_the_cache_budget() {
        assert_eq!(LiftedCallees::default().recent.len() * SHARD_BYTES, 1 << 20);
        assert_eq!(
            LiftedCallees::for_shared_sweep().recent.len() * SHARD_BYTES,
            16 << 20
        );
    }

    #[test]
    fn shared_lifts_keep_limit_and_profile_boundaries() {
        use crate::strings::{fixtures, import_fixture};
        let scratch = fixtures::Scratch::new("lifted-callee-shards");
        let binary_id = import_fixture(&scratch.0, &fixtures::elf64_code(&[0x90, 0x90, 0xc3]));
        let snapshot = crate::store::open_snapshot(&scratch.0, &binary_id).unwrap();
        let image = Image::open(&snapshot).unwrap();
        let cache = LiftedCallees::for_shared_sweep();
        let full = Limits {
            max_instructions: 64,
            max_blocks: 16,
        };
        let short = Limits {
            max_instructions: 1,
            ..full
        };
        let read = |limits, profile| cache.read(&image, 0x1000, None, limits, profile).unwrap();
        let known = read(full, AnalysisProfile::Current);
        let clipped = read(short, AnalysisProfile::Current);
        assert_eq!(known.graph().instruction_count, 3);
        assert_eq!(clipped.graph().instruction_count, 1);
        assert!(!Arc::ptr_eq(&known, &read(full, AnalysisProfile::Direct)));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    assert!(Arc::ptr_eq(&known, &read(full, AnalysisProfile::Current)));
                    assert!(Arc::ptr_eq(
                        &clipped,
                        &read(short, AnalysisProfile::Current)
                    ));
                });
            }
        });
    }
}

//! MIPS-I, R5900 and MIPS32/MIPS64 fetch order. Transfers and delay slots
//! retain their source addresses. R5900 and MIPS32/64 likely branches bypass
//! the slot when not taken. The MIPS32/64 profile reads words in the image's
//! byte order and uses 64-bit addresses for N64.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::{Result, bail};
use iced_x86::FlowControl;

use super::{
    CodeSource, CodeWindow, DecodedInstructions, FunctionGraph, HARD_MAX_BLOCKS,
    HARD_MAX_INSTRUCTIONS, InstructionRecord, Limits, MAX_CACHED_WINDOWS, Successors, code_window,
    finish_graph, push_warning,
};
use crate::mips;

pub(crate) const BEFORE_SLOT: &str = "mips_delay";
pub(crate) const LOCAL_CALL: &str = "mips_delay_local_call";
pub(crate) const SLOT_END: &str = "mips_delay_end";

#[derive(Clone, Copy)]
enum Profile {
    MipsI {
        local_call_evidence: bool,
    },
    R5900,
    Mips {
        variant: crate::mips64::Variant,
        render_text: bool,
    },
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Self::MipsI { .. } => "MIPS-I",
            Self::R5900 => "R5900",
            Self::Mips { variant, .. } => variant.architecture(),
        }
    }

    /// Retain the likely bit while we have the native decode. The slot
    /// policy used to decode every conditional MIPS32/64 branch again.
    fn decode(self, address: u64, raw: &[u8; 4]) -> Option<(mips::Decoded, bool)> {
        match self {
            Self::MipsI { .. } => mips::decode(address, raw).map(|i| (i, false)),
            Self::R5900 => crate::r5900::decode(address, raw).map(|i| {
                let likely = i.flow == FlowControl::ConditionalBranch
                    && crate::r5900::is_branch_likely(u32::from_le_bytes(*raw));
                (i, likely)
            }),
            Self::Mips {
                variant,
                render_text,
            } => crate::mips64::decode(variant, address, raw).map(|insn| {
                (
                    crate::mips64::traversal_view(variant, &insn, render_text),
                    insn.likely,
                )
            }),
        }
    }

    /// The word in the image's byte order.
    fn word(self, raw: [u8; 4]) -> u32 {
        match self {
            Self::Mips { variant, .. } => variant.word(raw),
            _ => u32::from_le_bytes(raw),
        }
    }

    fn advance(self, address: u64) -> u64 {
        match self {
            Self::Mips { variant, .. } => variant.advance(address, 4),
            _ => u64::from((address as u32).wrapping_add(4)),
        }
    }

    fn address_space_end(self) -> u64 {
        match self {
            Self::Mips { variant, .. } => variant.address_space_end(),
            _ => 1 << 32,
        }
    }

    fn conditional_call(self, instruction: &mips::Decoded) -> Option<u64> {
        if matches!(self, Self::R5900 | Self::Mips { .. })
            && matches!(
                instruction.control,
                Some(mips::Control::Conditional { link: Some(_), .. })
            )
        {
            instruction.target
        } else {
            None
        }
    }
}

struct Traversal<'a, S> {
    source: &'a S,
    windows: VecDeque<CodeWindow>,
    cache_capacity: usize,
    records: DecodedInstructions,
    leaders: BTreeSet<u64>,
    slots: BTreeSet<u64>,
    resumed_syscalls: BTreeSet<u64>,
    calls: BTreeMap<u64, u64>,
    queue: VecDeque<u64>,
    warnings: Vec<String>,
    partial: bool,
    limits: Limits,
    profile: Profile,
}

pub(super) fn analyze(
    source: &impl CodeSource,
    entry: u64,
    limits: Limits,
    local_call_evidence: bool,
) -> Result<FunctionGraph> {
    analyze_profile(
        source,
        entry,
        limits,
        Profile::MipsI {
            local_call_evidence,
        },
    )
}

pub(super) fn analyze_mips(
    source: &impl CodeSource,
    entry: u64,
    limits: Limits,
    variant: crate::mips64::Variant,
) -> Result<FunctionGraph> {
    analyze_profile(
        source,
        entry,
        limits,
        Profile::Mips {
            variant,
            render_text: true,
        },
    )
}

/// Only for the private graph handed to the MIPS32/64 lifter.
pub(super) fn analyze_mips_callee(
    source: &impl CodeSource,
    entry: u64,
    limits: Limits,
    variant: crate::mips64::Variant,
) -> Result<FunctionGraph> {
    analyze_profile(
        source,
        entry,
        limits,
        Profile::Mips {
            variant,
            render_text: false,
        },
    )
}

pub(super) fn analyze_r5900(
    source: &impl CodeSource,
    entry: u64,
    limits: Limits,
) -> Result<FunctionGraph> {
    analyze_profile(source, entry, limits, Profile::R5900)
}

fn analyze_profile(
    source: &impl CodeSource,
    entry: u64,
    limits: Limits,
    profile: Profile,
) -> Result<FunctionGraph> {
    let _timing = crate::wall::enter(crate::wall::Stage::Mips);
    let architecture = profile.name();
    if limits.max_instructions == 0
        || limits.max_blocks == 0
        || limits.max_instructions > HARD_MAX_INSTRUCTIONS
        || limits.max_blocks > HARD_MAX_BLOCKS
    {
        bail!("invalid {architecture} analysis limits");
    }
    if entry >= profile.address_space_end() || !entry.is_multiple_of(4) {
        bail!("0x{entry:x} is outside the aligned {architecture} address space");
    }
    if !source.is_executable_address(entry) {
        bail!("0x{entry:x} is not in file-backed executable memory");
    }
    let mut walk = Traversal {
        source,
        windows: VecDeque::new(),
        cache_capacity: if source.can_reuse_code_windows() {
            MAX_CACHED_WINDOWS
        } else {
            0
        },
        records: DecodedInstructions::default(),
        leaders: BTreeSet::from([entry]),
        slots: BTreeSet::new(),
        resumed_syscalls: BTreeSet::new(),
        calls: BTreeMap::new(),
        queue: VecDeque::from([entry]),
        warnings: Vec::new(),
        partial: false,
        limits,
        profile,
    };
    walk.run()?;
    if matches!(profile, Profile::Mips { .. }) {
        // Both sets grow monotonically. A two-word delay pair reserves two
        // slots but records at least the transfer even on failure. The
        // strict instruction bound in LimitUse::fits therefore leaves room
        // for every pair. finish_graph tracks the final split separately.
        super::limit_use::traversed(limits, walk.records.slots.len(), walk.leaders.len());
    }
    super::recycle_code_windows(walk.windows);
    // Sort compact slot numbers, not full instruction records. This reuses
    // the per-thread traversal buffers and avoids a second flat copy of the
    // records between decoding and block assembly.
    let blocks = walk.records.into_blocks(&walk.leaders);
    Ok(finish_graph(
        entry,
        &[],
        blocks,
        walk.calls,
        walk.warnings,
        walk.partial,
        limits,
    ))
}

fn one_successor(next: u64) -> Successors {
    let mut edges = Successors::new();
    edges.push(next);
    edges
}

impl<S: CodeSource> Traversal<'_, S> {
    fn word(&mut self, address: u64) -> Result<Option<[u8; 4]>> {
        // A partial word leaves its bytes in the unexplored range.
        if !self.source.is_executable_address(address) {
            return Ok(None);
        }
        let bytes = code_window(
            self.source,
            &mut self.windows,
            address,
            self.cache_capacity,
            4,
        )?;
        Ok(bytes.get(..4).and_then(|word| word.try_into().ok()))
    }

    fn warn(&mut self, warning: String) {
        self.partial = true;
        push_warning(&mut self.warnings, warning);
    }

    fn room(&mut self, count: usize) -> bool {
        if count
            <= self
                .limits
                .max_instructions
                .saturating_sub(self.records.slots.len())
        {
            return true;
        }
        self.warn(format!(
            "instruction limit {} reached",
            self.limits.max_instructions
        ));
        self.queue.clear();
        false
    }

    fn record(
        &mut self,
        address: u64,
        raw: [u8; 4],
        decoded: Option<mips::Decoded>,
        flow: &'static str,
        successors: Successors,
    ) {
        self.records.insert(InstructionRecord {
            address,
            size: 4,
            bytes: crate::analysis::RecordBytes::new(&raw),
            text: decoded.map_or_else(
                || match self.profile {
                    Profile::Mips {
                        render_text: false, ..
                    } => String::new(),
                    _ => format!(".word 0x{:08x}", self.profile.word(raw)),
                },
                |i| i.text,
            ),
            flow: crate::analysis::Flow::from_static(flow),
            successors,
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        });
    }

    fn run(&mut self) -> Result<()> {
        let architecture = self.profile.name();
        while let Some(mut pc) = self.queue.pop_front() {
            if self.leaders.len() > self.limits.max_blocks {
                self.warn(format!("block limit {} reached", self.limits.max_blocks));
                break;
            }
            let mut previous = None;
            // A sequential path only inserts behind its cursor. Every
            // delay slot is also a record by the time another path runs.
            // Find the next occupied address once, and renew on wrap.
            let mut until = 0;
            loop {
                if pc >= until {
                    until = self
                        .records
                        .slots
                        .first_in(pc, u64::MAX)
                        .unwrap_or(u64::MAX);
                    if pc == until {
                        if self.slots.contains(&pc) {
                            self.warn(format!(
                                "control enters {architecture} delay slot 0x{pc:x} directly"
                            ));
                        }
                        break;
                    }
                }
                if !self.room(1) {
                    break;
                }
                let Some(raw) = self.word(pc)? else {
                    self.warn(format!(
                        "missing {architecture} instruction word at 0x{pc:x}"
                    ));
                    break;
                };
                let Some((decoded, likely)) = self.profile.decode(pc, &raw) else {
                    self.warn(format!(
                        "unsupported {architecture} instruction at 0x{pc:x}"
                    ));
                    self.record(pc, raw, None, "opaque", Successors::new());
                    break;
                };
                if decoded.control.is_some() {
                    if decoded.flow == FlowControl::ConditionalBranch && likely {
                        self.likely_delay(pc, raw, decoded)?;
                    } else {
                        self.delay(pc, raw, decoded)?;
                    }
                    break;
                }
                if decoded.flow != FlowControl::Next {
                    if matches!(self.profile, Profile::R5900)
                        && !self.leaders.contains(&pc)
                        && let Some(code) = previous.and_then(|word| {
                            mips::r5900_setup_syscall(word, u32::from_le_bytes(raw))
                        })
                    {
                        // The previous instruction ran in this linear path.
                        // A BIOS exception/failure path remains unmodeled.
                        self.resumed_syscalls.insert(pc);
                        self.warn(format!(
                            "R5900 setup syscall {code} at 0x{pc:x} may resume; BIOS effects are unresolved"
                        ));
                        let next = self.profile.advance(pc);
                        self.record(
                            pc,
                            raw,
                            Some(decoded),
                            "r5900_syscall_resume",
                            one_successor(next),
                        );
                        previous = None;
                        if next < pc {
                            until = 0;
                        }
                        pc = next;
                        continue;
                    }
                    // A MIPS32/64 trap (`break`, `sdbbp`, `eret`) ends the
                    // path on purpose; MIPS-I and R5900 exceptions stay
                    // unresolved.
                    if !matches!(self.profile, Profile::Mips { .. }) {
                        self.warn(format!("unresolved {architecture} exception at 0x{pc:x}"));
                    }
                    self.record(pc, raw, Some(decoded), "trap", Successors::new());
                    break;
                }
                let next = self.profile.advance(pc);
                self.record(pc, raw, Some(decoded), "next", one_successor(next));
                previous = (next > pc).then_some(u32::from_le_bytes(raw));
                if next < pc {
                    until = 0;
                }
                pc = next;
            }
        }
        Ok(())
    }

    fn delay(&mut self, pc: u64, raw: [u8; 4], decoded: mips::Decoded) -> Result<()> {
        let architecture = self.profile.name();
        let slot = self.profile.advance(pc);
        // Keep the pair in one block even when the preceding sequential
        // block reached its maximum packed instruction count.
        self.leaders.insert(pc);
        if !self.room(2) {
            self.record(pc, raw, Some(decoded), "opaque", Successors::new());
            return Ok(());
        }
        if slot < pc || self.leaders.contains(&slot) || self.records.slots.contains_key(&slot) {
            self.warn(format!(
                "unrepresentable {architecture} delay-slot context at 0x{slot:x}"
            ));
            self.record(pc, raw, Some(decoded), "opaque", Successors::new());
            return Ok(());
        }
        let Some(slot_raw) = self.word(slot)? else {
            self.warn(format!("missing {architecture} delay slot at 0x{slot:x}"));
            self.record(pc, raw, Some(decoded), "opaque", Successors::new());
            return Ok(());
        };
        self.slots.insert(slot);
        let slot_instruction = self.profile.decode(slot, &slot_raw).map(|(i, _)| i);
        let mut successors = Successors::new();
        let mut transfer_flow = BEFORE_SLOT;
        if slot_instruction
            .as_ref()
            .is_some_and(|i| i.flow == FlowControl::Next && i.control.is_none())
        {
            let continuations = match decoded.flow {
                FlowControl::Call => {
                    if let Some(target) = decoded.target {
                        self.calls.insert(pc, target);
                        if matches!(
                            self.profile,
                            Profile::MipsI {
                                local_call_evidence: true
                            }
                        ) && matches!(
                            decoded.control,
                            Some(mips::Control::Direct { link: Some(31) })
                        ) && target != slot
                            && target != self.profile.advance(slot)
                            && !self.slots.contains(&target)
                            && self
                                .word(target)?
                                .is_some_and(|bytes| mips::decode(target, &bytes).is_some())
                        {
                            transfer_flow = LOCAL_CALL;
                        }
                    }
                    [Some(self.profile.advance(slot)), None]
                }
                FlowControl::IndirectCall => {
                    self.warn(format!(
                        "unresolved {architecture} indirect call at 0x{pc:x}"
                    ));
                    [Some(self.profile.advance(slot)), None]
                }
                FlowControl::ConditionalBranch => {
                    if let Some(target) = self.profile.conditional_call(&decoded) {
                        self.calls.insert(pc, target);
                        [Some(self.profile.advance(slot)), None]
                    } else {
                        [decoded.target, Some(self.profile.advance(slot))]
                    }
                }
                FlowControl::UnconditionalBranch => [decoded.target, None],
                FlowControl::Return => [None, None],
                _ => {
                    self.warn(format!(
                        "unresolved {architecture} indirect transfer at 0x{pc:x}"
                    ));
                    [None, None]
                }
            };
            for target in continuations.into_iter().flatten() {
                if self.enqueue_successor(pc, target) {
                    successors.push(target);
                }
            }
            successors.dedup();
        } else {
            self.warn(format!(
                "unmodeled instruction in {architecture} delay slot at 0x{slot:x}"
            ));
        }
        self.record(pc, raw, Some(decoded), transfer_flow, one_successor(slot));
        self.record(slot, slot_raw, slot_instruction, SLOT_END, successors);
        Ok(())
    }

    /// Split the taken delay slot into a separate basic block. The branch's
    /// other edge goes directly to PC+8 and never executes the slot.
    fn likely_delay(&mut self, pc: u64, raw: [u8; 4], decoded: mips::Decoded) -> Result<()> {
        let slot = self.profile.advance(pc);
        let fallthrough = self.profile.advance(slot);
        if !self.room(2) {
            self.record(pc, raw, Some(decoded), "opaque", Successors::new());
            return Ok(());
        }
        let mut branch_edges = Successors::new();
        if slot < pc || self.leaders.contains(&slot) || self.records.slots.contains_key(&slot) {
            self.warn(format!(
                "unrepresentable R5900 likely slot context at 0x{slot:x}"
            ));
        } else if let Some(slot_raw) = self.word(slot)? {
            self.slots.insert(slot);
            self.leaders.insert(slot);
            branch_edges.push(slot);
            let slot_instruction = self.profile.decode(slot, &slot_raw).map(|(i, _)| i);
            let mut slot_edges = Successors::new();
            if slot_instruction
                .as_ref()
                .is_some_and(|i| i.flow == FlowControl::Next && i.control.is_none())
            {
                let target = if let Some(target) = self.profile.conditional_call(&decoded) {
                    self.calls.insert(pc, target);
                    Some(fallthrough)
                } else {
                    decoded.target
                };
                if let Some(target) = target
                    && self.enqueue_successor(pc, target)
                {
                    slot_edges.push(target);
                }
            } else {
                self.warn(format!(
                    "unmodeled instruction in R5900 likely slot at 0x{slot:x}"
                ));
            }
            self.record(slot, slot_raw, slot_instruction, SLOT_END, slot_edges);
        } else {
            self.warn(format!("missing R5900 likely delay slot at 0x{slot:x}"));
        }
        if self.enqueue_successor(pc, fallthrough) {
            branch_edges.push(fallthrough);
        }
        self.record(pc, raw, Some(decoded), "conditional_branch", branch_edges);
        Ok(())
    }

    fn enqueue_successor(&mut self, pc: u64, target: u64) -> bool {
        if self.resumed_syscalls.contains(&target) {
            self.warn(format!(
                "unexplored R5900 successor 0x{target:x} of 0x{pc:x} skips the syscall setup"
            ));
            return false;
        }
        let enters_slot = self.slots.contains(&target);
        if enters_slot || !self.source.is_executable_address(target) {
            let architecture = self.profile.name();
            self.warn(format!(
                "unexplored {architecture} successor 0x{target:x} of 0x{pc:x}"
            ));
            // A likely slot is a distinct block. An ordinary jump to that
            // address must not inherit the pending branch's destination.
            return !enters_slot || matches!(self.profile, Profile::MipsI { .. });
        } else if self.leaders.insert(target) {
            self.queue.push_back(target);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::AnalysisStatus;

    struct Fixture(Vec<u8>);

    const ENTRY: u64 = 0x1000;
    const JR_RA: u32 = 0x03e0_0008;

    impl CodeSource for Fixture {
        fn is_executable_address(&self, address: u64) -> bool {
            address
                .checked_sub(ENTRY)
                .is_some_and(|offset| offset < self.0.len() as u64)
        }

        fn read_code(&self, address: u64, max_len: usize) -> Result<Vec<u8>> {
            let offset = address.checked_sub(ENTRY).unwrap() as usize;
            Ok(self.0[offset..self.0.len().min(offset.saturating_add(max_len))].to_vec())
        }
    }

    fn graph(words: &[u32]) -> FunctionGraph {
        let source = Fixture(words.iter().flat_map(|word| word.to_le_bytes()).collect());
        let limits = Limits {
            max_instructions: 64,
            max_blocks: 16,
        };
        analyze_r5900(&source, ENTRY, limits).unwrap()
    }

    #[test]
    fn r5900_likely_executes_the_original_slot_only_on_the_taken_path() {
        // beql a0,zero,0x1010; sq zero,0(v0).
        let graph = graph(&[0x5080_0003, 0x7c40_0000, JR_RA, 0, JR_RA, 0]);
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert_eq!(graph.blocks[0].start, ENTRY);
        assert_eq!(graph.blocks[0].successors[..], [0x1004, 0x1008]);
        assert_eq!(graph.blocks[1].start, 0x1004);
        assert_eq!(graph.blocks[1].successors[..], [0x1010]);
        assert_eq!(graph.blocks[1].instructions[0].bytes, "0000407c");
        assert!(graph.blocks[1].instructions[0].text.starts_with("sq "));
        assert_eq!(graph.blocks[2].start, 0x1008);
        assert_eq!(graph.blocks[3].start, 0x1010);
    }

    #[test]
    fn r5900_likely_retains_annulled_path_when_taken_slot_is_unmodeled() {
        let graph = graph(&[0x5080_0003, JR_RA, JR_RA, 0, JR_RA, 0]);
        assert_eq!(graph.status, AnalysisStatus::Partial);
        assert_eq!(graph.blocks[0].successors[..], [0x1004, 0x1008]);
        assert!(graph.blocks[1].successors.is_empty());
        assert_eq!(graph.blocks[2].start, 0x1008);
        assert!(!graph.blocks.iter().any(|block| block.start == 0x1010));
    }

    #[test]
    fn r5900_conditional_link_names_the_call_and_keeps_call_continuation() {
        // bgezall a0,0x1010 conditionally calls, returning to PC+8.
        let graph = graph(&[0x0493_0003, 0, JR_RA, 0, JR_RA, 0]);
        assert_eq!(graph.call_targets, [0x1010]);
        assert_eq!(graph.blocks[0].successors[..], [0x1004, 0x1008]);
        assert_eq!(graph.blocks[1].successors[..], [0x1008]);
        assert!(!graph.blocks.iter().any(|block| block.start == 0x1010));
    }

    #[test]
    fn r5900_direct_jump_into_a_likely_slot_does_not_reuse_the_taken_context() {
        // beql a0,zero,0x1014; nop; j 0x1004; nop.
        let graph = graph(&[0x5080_0004, 0, 0x0800_0401, 0, 0, JR_RA, 0]);
        assert_eq!(graph.status, AnalysisStatus::Partial);
        assert_eq!(graph.blocks[1].successors[..], [0x1014]);
        let ordinary_jump = graph
            .blocks
            .iter()
            .find(|block| block.start == 0x1008)
            .unwrap();
        assert!(ordinary_jump.successors.is_empty());
        assert!(
            graph
                .warnings
                .iter()
                .any(|warning| warning.contains("successor 0x1004"))
        );
    }

    #[test]
    fn r5900_only_qualified_sequential_setup_syscalls_get_possible_continuations() {
        let graph = graph(&[
            0x2403_003c,
            0x0000_000c, // SetupThread
            0x2403_003d,
            0x0000_000c, // SetupHeap
            0x2403_0064,
            0x0000_000c, // FlushCache
            0x2403_0004,
            0x0000_000c, // Exit
            JR_RA,
            0,
        ]);
        let rows = graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .collect::<Vec<_>>();
        assert_eq!(graph.status, AnalysisStatus::Partial);
        assert_eq!(rows.len(), 8);
        for index in [1, 3, 5] {
            assert_eq!(rows[index].flow, "r5900_syscall_resume");
            assert_eq!(rows[index].successors[..], [rows[index + 1].address]);
            assert_eq!(rows[index].bytes, "0c000000");
        }
        assert_eq!(rows[7].flow, "trap");
        assert!(rows[7].successors.is_empty());
    }

    #[test]
    fn r5900_jump_to_syscall_does_not_treat_the_preceding_word_as_executed() {
        // Jump over the apparent SetupThread immediate to the syscall.
        let graph = graph(&[0x0800_0404, 0, 0, 0x2403_003c, 0x0000_000c, JR_RA, 0]);
        let syscall = &graph.blocks.last().unwrap().instructions[0];
        assert_eq!(graph.status, AnalysisStatus::Partial);
        assert_eq!(syscall.address, 0x1010);
        assert_eq!(syscall.flow, "trap");
        assert!(syscall.successors.is_empty());
    }

    struct Based(u64, Vec<u8>);

    impl CodeSource for Based {
        fn is_executable_address(&self, address: u64) -> bool {
            address
                .checked_sub(self.0)
                .is_some_and(|offset| offset < self.1.len() as u64)
        }

        fn read_code(&self, address: u64, max_len: usize) -> Result<Vec<u8>> {
            let offset = (address - self.0) as usize;
            Ok(self.1[offset..self.1.len().min(offset.saturating_add(max_len))].to_vec())
        }
    }

    fn mips_graph(variant: crate::mips64::Variant, base: u64, words: &[u32]) -> FunctionGraph {
        let bytes = words
            .iter()
            .flat_map(|word| {
                if variant.big_endian {
                    word.to_be_bytes()
                } else {
                    word.to_le_bytes()
                }
            })
            .collect();
        let limits = Limits {
            max_instructions: 64,
            max_blocks: 16,
        };
        analyze_mips(&Based(base, bytes), base, limits, variant).unwrap()
    }

    #[test]
    fn mips_callee_matches_rendered_graph_and_lift_across_abis() {
        let limits = Limits {
            max_instructions: 64,
            max_blocks: 16,
        };
        for variant in crate::mips64::Variant::ALL {
            // A diamond with a shared return, a likely slot, and an
            // unsupported delay word (the .word rendering path).
            for words in [
                &[0x1480_0003, 0, 0x2402_0001, 0, JR_RA, 0][..],
                &[0x5080_0003, 0x2402_0001, JR_RA, 0, JR_RA, 0],
                &[JR_RA, 0x0000_0005],
            ] {
                let source = Fixture(
                    words
                        .iter()
                        .flat_map(|word| {
                            if variant.big_endian {
                                word.to_be_bytes()
                            } else {
                                word.to_le_bytes()
                            }
                        })
                        .collect(),
                );
                let mut full = analyze_mips(&source, ENTRY, limits, variant).unwrap();
                let mut callee = analyze_mips_callee(&source, ENTRY, limits, variant).unwrap();
                for graph in [&mut full, &mut callee] {
                    graph.format = "elf".into();
                    graph.architecture = variant.architecture().into();
                }
                assert_eq!(
                    serde_json::to_value(crate::ir::lift_function(&full)).unwrap(),
                    serde_json::to_value(crate::ir::lift_function(&callee)).unwrap()
                );
                assert_eq!(full.instruction_count, words.len());
                for row in full.blocks.iter_mut().flat_map(|b| &mut b.instructions) {
                    assert!(!row.text.is_empty());
                    row.text.clear();
                }
                assert_eq!(
                    serde_json::to_value(full).unwrap(),
                    serde_json::to_value(callee).unwrap()
                );
            }
        }
    }

    #[test]
    fn mips_linear_run_refreshes_the_next_record_after_a_32_bit_wrap() {
        use crate::mips64::{Abi, Variant};
        struct Wrapped;
        impl CodeSource for Wrapped {
            fn is_executable_address(&self, address: u64) -> bool {
                matches!(address, 0 | 4 | 8 | 0xffff_fffc)
            }

            fn read_code(&self, address: u64, _: usize) -> Result<Vec<u8>> {
                let word: u32 = match address {
                    0 => 0x1480_fffe,     // bnez $a0, 0xfffffffc
                    4 | 0xffff_fffc => 0, // nop
                    8 => 0x0000_000d,     // break
                    _ => panic!("unexpected fetch at {address:#x}"),
                };
                Ok(word.to_le_bytes().to_vec())
            }
        }
        let limits = Limits {
            max_instructions: 16,
            max_blocks: 8,
        };
        let graph = analyze_mips(&Wrapped, 0, limits, Variant::new(Abi::O32, false)).unwrap();
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert_eq!(graph.instruction_count, 4);
        assert_eq!(graph.blocks.last().unwrap().successors[..], [0]);
    }

    #[test]
    fn mips_pooled_records_preserve_order_and_delay_pair_across_tree_promotion() {
        use crate::mips64::{Abi, Variant};
        let variant = Variant::new(Abi::O32, false);
        let mut words = vec![0u32; crate::analysis::SORTED_SLOTS_LIMIT + 1];
        words.extend([JR_RA, 0]);
        let limits = Limits {
            max_instructions: words.len() + 1,
            max_blocks: 64,
        };
        let code = Fixture(words.iter().copied().flat_map(u32::to_le_bytes).collect());
        let graph = analyze_mips(&code, ENTRY, limits, variant).unwrap();
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert_eq!(graph.instruction_count, words.len());
        for (i, row) in graph
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .enumerate()
        {
            assert_eq!(row.address, ENTRY + 4 * i as u64);
        }
        let tail = &graph.blocks.last().unwrap().instructions;
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].flow, BEFORE_SLOT);
        assert_eq!(tail[1].flow, SLOT_END);
        // A small traversal immediately reuses the cleared buffers.
        let fresh = mips_graph(variant, ENTRY, &[JR_RA, 0]);
        assert_eq!(fresh.instruction_count, 2);
        assert_eq!(fresh.blocks.len(), 1);
    }

    #[test]
    fn mips_signature_limits_count_delay_pairs_and_split_blocks() {
        use crate::mips64::{Abi, Variant};
        let variant = Variant::new(Abi::O32, false);
        let words = [0u32, JR_RA, 0];
        let code = Fixture(words.into_iter().flat_map(u32::to_le_bytes).collect());
        let limits = Limits {
            max_instructions: 16,
            max_blocks: 8,
        };
        let run = |limits| analyze_mips(&code, ENTRY, limits, variant).unwrap();
        let (mut wide, used) = crate::analysis::limit_use::track(limits, || run(limits));
        assert_eq!(wide.status, AnalysisStatus::Complete);
        assert!(!used.fits(Limits {
            max_instructions: 2,
            ..limits
        }));
        assert!(!used.fits(Limits {
            max_blocks: 1,
            ..limits
        }));
        let narrow = Limits {
            max_instructions: 4,
            max_blocks: 2,
        };
        assert!(used.fits(narrow));
        wide.limits = narrow;
        assert_eq!(
            serde_json::to_value(wide).unwrap(),
            serde_json::to_value(run(narrow)).unwrap()
        );
        let clipped = Limits {
            max_instructions: 2,
            ..limits
        };
        let (short, used) = crate::analysis::limit_use::track(clipped, || run(clipped));
        assert_eq!(short.status, AnalysisStatus::Partial);
        assert!(used.stopped());
        assert!(!used.same_under(limits));
    }

    #[test]
    fn mips32_big_endian_pairs_slots_and_ends_paths_at_returns_and_traps() {
        use crate::mips64::{Abi, Variant};
        // bnez $a0, +0xc ; addiu $v0, $zero, 1 ; jr $ra ; nop ; break 7
        let graph = mips_graph(
            Variant::new(Abi::O32, true),
            0x40_0000,
            &[0x1480_0003, 0x2402_0001, JR_RA, 0, 0x0007_000d],
        );
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert_eq!(graph.blocks[0].instructions[0].flow, BEFORE_SLOT);
        assert_eq!(graph.blocks[0].instructions[1].flow, SLOT_END);
        assert_eq!(graph.blocks[0].successors[..], [0x40_0010, 0x40_0008]);
        assert!(graph.blocks[0].instructions[0].text.starts_with("bnez $a0"));
        assert_eq!(graph.blocks[0].instructions[0].bytes, "14800003");
        let trap = graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|record| record.address == 0x40_0010)
            .unwrap();
        assert_eq!(trap.flow, "trap");
    }

    #[test]
    fn mips64_addresses_above_four_gib_and_likely_slots() {
        use crate::mips64::{Abi, Variant};
        let base = 0x1_2000_0000;
        // beql $a0, $zero, +0xc ; daddiu $v0, $zero, 1 ; jr $ra ; nop ; jr $ra ; nop
        let graph = mips_graph(
            Variant::new(Abi::N64, false),
            base,
            &[0x5080_0003, 0x6402_0001, JR_RA, 0, JR_RA, 0],
        );
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert_eq!(graph.blocks[0].successors[..], [base + 4, base + 8]);
        assert_eq!(graph.blocks[1].start, base + 4);
        assert_eq!(graph.blocks[1].successors[..], [base + 0x10]);
        // A 32-bit variant rejects the same entry.
        let bytes = vec![0; 8];
        assert!(
            analyze_mips(
                &Based(base, bytes),
                base,
                Limits {
                    max_instructions: 8,
                    max_blocks: 4
                },
                Variant::new(Abi::O32, false)
            )
            .is_err()
        );
    }
}

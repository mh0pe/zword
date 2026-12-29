//! Landing pads often branch into the same cleanup code. Retain at most
//! the preceding pad's graph while reading the next pad for this owner.
//! Only the image reader can supply a graph. The current traversal still
//! reads its own bytes and decides reachability, budgets and every cut.

use std::cell::RefCell;
use std::sync::Arc;

use super::{CodeSource, FunctionGraph, InstructionRecord, InstructionSet, direct_record_target};

#[derive(Default)]
pub(crate) struct PreviousPad(Option<Arc<FunctionGraph>>);

thread_local! {
    // CalleeSource can be wrapped by recording, names and export lookups.
    // The scope bridges only the synchronous landing_pad_graph call.
    static READING: RefCell<Option<PreviousPad>> = const { RefCell::new(None) };
}

impl PreviousPad {
    pub(crate) fn read<T>(&mut self, fetch: impl FnOnce() -> T) -> T {
        struct Restore(Option<PreviousPad>);
        impl Drop for Restore {
            fn drop(&mut self) {
                READING.replace(self.0.take());
            }
        }
        let _restore = Restore(READING.replace(Some(std::mem::take(self))));
        let answer = fetch();
        *self = READING.take().unwrap_or_default();
        answer
    }

    /// Only freshly analyzed ELF A64 graphs can supply runs. Never
    /// install a graph returned by a log or another external source.
    pub(crate) fn remember(graph: &Arc<FunctionGraph>) {
        if graph.format == "elf" && graph.architecture == "aarch64" {
            READING.with_borrow_mut(|slot| {
                if let Some(previous) = slot {
                    previous.0 = Some(Arc::clone(graph));
                }
            });
        }
    }

    pub(super) fn current() -> Option<Arc<FunctionGraph>> {
        READING.with_borrow(|slot| slot.as_ref()?.0.clone())
    }
}

/// Find the suffix at this address, even when different incoming edges
/// made the previous block start earlier. Checks in the caller exclude a
/// clipped read, an instruction overlap and the alternate decoders.
pub(super) fn suffix(graph: &FunctionGraph, address: u64) -> Option<&[InstructionRecord]> {
    let index = graph.blocks.partition_point(|b| b.start <= address);
    let block = graph.blocks.get(index.checked_sub(1)?)?;
    let offset = usize::try_from((address - block.start) / 4).ok()?;
    let rows = block.instructions.get(offset..)?;
    (rows.first()?.address == address).then_some(rows)
}

pub(super) enum Step {
    Next,
    Call(u64),
    Stop,
}

/// The only reusable transfers are those whose original decoding is
/// local to this word. In particular a call cut by a noreturn proof in
/// the old graph must be reexamined in the new one.
pub(super) fn step(
    row: &InstructionRecord,
    address: u64,
    bytes: &[u8],
    source: &impl CodeSource,
) -> Option<Step> {
    if row.address != address
        || row.size != 4
        || row.bytes.as_slice() != bytes
        || row.go_call.is_some()
        || row.jump_table.is_some()
        || row.pe_import.is_some()
        || row.xbe_kernel_import.is_some()
        || row.thumb_it.is_some()
        || row.text.is_empty()
    {
        return None;
    }
    match (row.flow.as_str(), row.successors.as_slice()) {
        // SVC #0 depends on how the path entered this block.
        ("next" | "call", [next])
            if bytes != super::linux_syscalls::SVC_0
                && address.checked_add(4) == Some(*next)
                && source.is_executable_address(*next) =>
        {
            if row.flow == "next" {
                Some(Step::Next)
            } else {
                direct_record_target(InstructionSet::Aarch64, row).map(Step::Call)
            }
        }
        ("return", []) | ("branch", [_]) | ("conditional_branch", [_, _]) => Some(Step::Stop),
        _ => None,
    }
}

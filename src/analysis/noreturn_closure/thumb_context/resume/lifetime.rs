//! Normal save and nonlocal resume are different continuations. The
//! instruction reader recovers a conditional layout. It has no evidence
//! that this activation executed, survived or still owns the frame.
use super::{Pair, Transfer};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(super) struct Slot {
    pub(super) address: u64,
    // The saved architectural value. None denotes a spare word which
    // must still be initialized and readable.
    pub(super) register: Option<u8>,
    pub(super) store_pc: u64,
    pub(super) load_pc: u64,
}

#[derive(Debug, Serialize)]
pub(super) struct Nonlocal {
    branch_pc: u64,
    continuation: u64,
    restored_successor: u64,
    saved_link: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Need {
    CompleteScan,
    ConsistentLayout,
    ExecutedMappingAndUnpredicatedBoundaries,
    DominatingCompletedSave,
    FreshLiveGeneration,
    SameOwnerWithoutNestedSaveOrReentry,
    ActiveStackAndBank,
    DisjointFrameAndStack,
    AllOrdinaryAndExternalWriters,
    InterruptInterferenceExcluded,
    DmaInterferenceExcluded,
    SuccessfulOrderedAccesses,
}

#[derive(Debug, Serialize)]
pub(super) struct Projection {
    save_call: u64,
    // Conditional on executing the matched instructions in order.
    slots_if_completed: Vec<Slot>,
    nonlocal_if_live: Option<Nonlocal>,
    // Bit n denotes byte frame_start + n. The state is a must fact
    // intersected across alternatives. It cannot establish ownership.
    preserved_byte_mask: u64,
    outstanding: BTreeSet<Need>,
    established: bool,
}

// Construct the symbolic save transfer in increasing store order. These
// offsets belong to the exact instruction forms recognized by Reader.
// The spare word is read first on the descending restore.
pub(super) fn layout(t: Transfer, p: &Pair) -> Option<(Vec<Slot>, Nonlocal)> {
    if t.base == 0
        || t.base & 3 != 0
        || t.end > u64::from(u32::MAX)
        || (p.save | p.call | p.initial_successor | p.restored_successor | t.restore) & 1 != 0
        || p.call >= 0xefff_fff8
        || p.save >= 0xf0000000
        || t.restore >= 0xf0000000
        || p.call + 4 != p.continuation
        || p.saved_link != (p.continuation | 1)
        || p.initial_successor == p.restored_successor
        || p.initial_successor > u64::from(u32::MAX)
        || p.restored_successor > u64::from(u32::MAX)
    {
        return None;
    }
    let mut slots = Vec::new();
    let mut add = |register, store, load| -> Option<()> {
        let address = t.base.checked_add(4 * slots.len() as u64)?;
        slots.push(Slot {
            address,
            register,
            store_pc: p.save.checked_add(store)?,
            load_pc: t.restore.checked_add(load)?,
        });
        Some(())
    };
    let ret = match (t.end.checked_sub(t.base)?, p.scratch_below_sp, p.veneer) {
        (40, 0, None) => {
            for reg in 4..=11 {
                add(Some(reg), 2, 0)?;
            }
            add(Some(13), 2, 0)?; // IP captured SP before STMIA
            add(Some(14), 2, 0)?;
            12
        }
        (44, 8, Some(veneer)) if veneer & 1 == 0 && veneer < 0xf0000000 => {
            for reg in 8..=11 {
                add(Some(reg), 0, 30)?;
            }
            add(Some(14), 0, 30)?;
            for reg in 4..=7 {
                add(Some(reg), 4, 26)?;
            }
            add(Some(13), 6, 14)?;
            add(None, 20, 6)?;
            34
        }
        _ => return None,
    };
    let branch_pc = t.restore.checked_add(ret)?;
    if branch_pc >= u64::from(u32::MAX)
        || slots
            .iter()
            .any(|s| s.address + 4 > t.end || s.store_pc >= u64::from(u32::MAX))
        || !slots
            .iter()
            .any(|s| s.register == Some(13) && s.address == t.sp)
        || !slots
            .iter()
            .any(|s| s.register == Some(14) && s.address == t.lr)
    {
        return None;
    }
    Some((
        slots,
        Nonlocal {
            branch_pc,
            continuation: p.continuation,
            restored_successor: p.restored_successor,
            saved_link: p.saved_link,
        },
    ))
}

// Facts required of a complete execution interval, including all paths
// through restore. Generation is a fresh activation identity, never a
// register value or a hash of the frame. The current scanner supplies
// no such dynamic facts. None means unknown, including for writer lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Activation {
    owner: u64,
    generation: u64,
    bank: u8,
    stack: [u64; 2],
    saved_sp: u64,
}

#[derive(Default)]
struct Interval<'a> {
    // Verified executed call, save and restore under one code mapping.
    executed: Option<[u64; 3]>,
    // Ordered, completed symbolic stores of the dominating save.
    completed: Option<&'a [Slot]>,
    // The generation counter strictly before that save, without wrap.
    prior_generation: Option<u64>,
    // Exhaustive activation history from save through restored transfer.
    active: Option<&'a [Activation]>,
    // All other physical writes, including external effects and aliases,
    // as half-open byte ranges. Unknown addresses invalidate every byte.
    ordinary: Option<&'a [[u64; 2]]>,
    interrupts: Option<&'a [[u64; 2]]>,
    dma: Option<&'a [[u64; 2]]>,
    // Bounds of the successful, ordered, non-faulting frame accesses.
    accessed: Option<[u64; 2]>,
}

fn overlap([a, b]: [u64; 2], [c, d]: [u64; 2]) -> bool {
    a < d && c < b
}

impl Projection {
    fn observe(&mut self, t: Transfer, p: &Pair, interval: &Interval<'_>) {
        let missing = &mut self.outstanding;
        if interval.executed != Some([p.call, p.save, t.restore]) {
            missing.insert(Need::ExecutedMappingAndUnpredicatedBoundaries);
        }
        if interval.completed != Some(self.slots_if_completed.as_slice()) {
            self.preserved_byte_mask = 0;
            missing.insert(Need::DominatingCompletedSave);
        }
        if interval.accessed != Some([t.base, t.end]) {
            missing.insert(Need::SuccessfulOrderedAccesses);
        }
        let active = interval.active.unwrap_or_default();
        let stack = if let [first, .., last] = active {
            if !interval
                .prior_generation
                .is_some_and(|g| g < first.generation)
                || active.iter().any(|a| a.generation != first.generation)
            {
                missing.insert(Need::FreshLiveGeneration);
            }
            if active
                .iter()
                .any(|a| a.owner != first.owner || a.generation != first.generation)
            {
                missing.insert(Need::SameOwnerWithoutNestedSaveOrReentry);
            }
            let [lo, hi] = first.stack;
            let valid = first.bank <= 1
                && lo < hi
                && hi <= 1 << 32
                && first.saved_sp < 1 << 32
                && first.saved_sp & 3 == 0
                && first.saved_sp <= hi
                && first
                    .saved_sp
                    .checked_sub(u64::from(p.scratch_below_sp))
                    .is_some_and(|v| v >= lo)
                && last == first
                && active.iter().all(|a| a == first);
            valid.then_some(first.stack)
        } else {
            missing.insert(Need::FreshLiveGeneration);
            missing.insert(Need::SameOwnerWithoutNestedSaveOrReentry);
            None
        };
        if stack.is_none() {
            missing.insert(Need::ActiveStackAndBank);
        }
        if stack.is_none_or(|s| overlap(s, [t.base, t.end])) {
            missing.insert(Need::DisjointFrameAndStack);
        }
        for (writers, reason) in [
            (interval.ordinary, Need::AllOrdinaryAndExternalWriters),
            (interval.interrupts, Need::InterruptInterferenceExcluded),
            (interval.dma, Need::DmaInterferenceExcluded),
        ] {
            let Some(writers) = writers else {
                self.preserved_byte_mask = 0;
                missing.insert(reason);
                continue;
            };
            for &[lo, hi] in writers {
                if lo >= hi || hi > 1 << 32 {
                    self.preserved_byte_mask = 0;
                    missing.insert(reason);
                    break;
                }
                if stack.is_none_or(|s| overlap(s, [lo, hi])) {
                    missing.insert(reason);
                }
                for addr in lo.max(t.base)..hi.min(t.end) {
                    self.preserved_byte_mask &= !(1u64 << (addr - t.base));
                    missing.insert(reason);
                }
            }
        }
    }
}

fn project(t: Transfer, p: &Pair, limited: bool, paths: &[Interval<'_>]) -> Projection {
    let mut out = Projection {
        save_call: p.call,
        slots_if_completed: Vec::new(),
        nonlocal_if_live: None,
        preserved_byte_mask: 0,
        outstanding: BTreeSet::new(),
        established: false,
    };
    if limited {
        out.outstanding.insert(Need::CompleteScan);
    }
    let Some((slots, transfer)) = layout(t, p) else {
        out.outstanding.insert(Need::ConsistentLayout);
        return out;
    };
    out.slots_if_completed = slots;
    out.nonlocal_if_live = Some(transfer);
    let all = (1u64 << (t.end - t.base)) - 1;
    out.preserved_byte_mask = all;
    if paths.is_empty() {
        out.observe(t, p, &Interval::default());
    }
    for path in paths {
        out.observe(t, p, path);
    }
    out.established = out.outstanding.is_empty() && out.preserved_byte_mask == all;
    out
}

pub(super) fn analyze(t: Transfer, p: &Pair, limited: bool) -> Projection {
    project(t, p, limited, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(descending: bool) -> (Transfer, Pair) {
        let base = 0x1000;
        let t = Transfer {
            base,
            end: base + if descending { 44 } else { 40 },
            sp: base + if descending { 36 } else { 32 },
            lr: base + if descending { 16 } else { 36 },
            restore: 0x80,
        };
        let p = Pair {
            call: 0x10,
            save: 0x40,
            veneer: descending.then_some(0x28),
            saved_link: 0x15,
            continuation: 0x14,
            initial_successor: 0x30,
            restored_successor: 0x38,
            scratch_below_sp: if descending { 8 } else { 0 },
        };
        (t, p)
    }

    const SAVED: Activation = Activation {
        owner: 2,
        generation: 7,
        bank: 0,
        stack: [0x2000, 0x3000],
        saved_sp: 0x2800,
    };

    fn complete<'a>(t: Transfer, p: &Pair, slots: &'a [Slot]) -> Interval<'a> {
        Interval {
            executed: Some([p.call, p.save, t.restore]),
            completed: Some(slots),
            prior_generation: Some(6),
            active: Some(&[SAVED, SAVED]),
            ordinary: Some(&[]),
            interrupts: Some(&[]),
            dma: Some(&[]),
            accessed: Some([t.base, t.end]),
        }
    }

    #[test]
    fn thumb_lifetime_candidate_is_only_a_nonlocal_possibility() {
        for descending in [false, true] {
            let (t, p) = fixture(descending);
            let r = analyze(t, &p, false);
            assert!(!r.established && r.preserved_byte_mask == 0);
            let edge = r.nonlocal_if_live.unwrap();
            assert_eq!(edge.branch_pc, t.restore + if descending { 34 } else { 12 });
            assert_eq!(edge.restored_successor, p.restored_successor);
            assert_eq!(edge.saved_link, p.continuation | 1);
            assert_eq!(r.slots_if_completed.len(), if descending { 11 } else { 10 });
            assert_eq!(
                r.slots_if_completed[0].register,
                Some(if descending { 8 } else { 4 })
            );
            for missing in [
                Need::DominatingCompletedSave,
                Need::FreshLiveGeneration,
                Need::ActiveStackAndBank,
                Need::AllOrdinaryAndExternalWriters,
                Need::InterruptInterferenceExcluded,
                Need::DmaInterferenceExcluded,
            ] {
                assert!(r.outstanding.contains(&missing));
            }
            assert!(
                analyze(t, &p, true)
                    .outstanding
                    .contains(&Need::CompleteScan)
            );
            let wrong = Transfer { lr: t.sp, ..t };
            assert!(analyze(wrong, &p, false).nonlocal_if_live.is_none());
        }
    }

    #[test]
    fn thumb_lifetime_rejects_interruption_stale_generation_and_reentry() {
        let (t, p) = fixture(true);
        let (slots, _) = layout(t, &p).unwrap();
        let good = || complete(t, &p, &slots);
        fn valid(t: Transfer, p: &Pair, proof: Interval<'_>) -> bool {
            project(t, p, false, &[proof]).established
        }
        assert!(valid(t, &p, good()));
        assert!(!project(t, &p, true, &[good()]).established);
        assert!(!valid(
            t,
            &p,
            Interval {
                completed: Some(&slots[..10]),
                ..good()
            }
        ));
        let mut reordered = slots.clone();
        reordered.swap(0, 1);
        assert!(!valid(
            t,
            &p,
            Interval {
                completed: Some(&reordered),
                ..good()
            }
        ));
        assert!(!valid(
            t,
            &p,
            Interval {
                prior_generation: Some(7),
                ..good()
            }
        ));
        assert!(!valid(
            t,
            &p,
            Interval {
                executed: None,
                ..good()
            }
        ));
        assert!(!valid(
            t,
            &p,
            Interval {
                active: None,
                ..good()
            }
        ));
        assert!(!valid(
            t,
            &p,
            Interval {
                accessed: None,
                ..good()
            }
        ));
        for other in [
            Activation { owner: 3, ..SAVED },
            Activation {
                generation: 8,
                ..SAVED
            },
            Activation { bank: 1, ..SAVED },
            Activation {
                saved_sp: SAVED.saved_sp + 4,
                ..SAVED
            },
        ] {
            // Endpoints agree. A different intervening activation still
            // invalidates the candidate even if all bytes are identical.
            let nested = [SAVED, other, SAVED];
            assert!(!valid(
                t,
                &p,
                Interval {
                    active: Some(&nested),
                    ..good()
                }
            ));
        }
        let short = Activation {
            saved_sp: SAVED.stack[0] + 4,
            ..SAVED
        };
        let short_stack = [short, short];
        assert!(!valid(
            t,
            &p,
            Interval {
                active: Some(&short_stack),
                ..good()
            }
        ));
        let overlapping = Activation {
            stack: [t.base, 0x3000],
            ..SAVED
        };
        let bad_stack = [overlapping, overlapping];
        assert!(!valid(
            t,
            &p,
            Interval {
                active: Some(&bad_stack),
                ..good()
            }
        ));
    }

    #[test]
    fn thumb_lifetime_meets_all_paths_and_invalidates_each_overlapping_byte() {
        for descending in [false, true] {
            let (t, p) = fixture(descending);
            let (slots, _) = layout(t, &p).unwrap();
            let good = || complete(t, &p, &slots);
            let outside = [[t.base - 1, t.base], [t.end, t.end + 1]];
            let disjoint = Interval {
                ordinary: Some(&outside),
                ..good()
            };
            assert!(project(t, &p, false, &[good(), disjoint]).established);
            for i in t.base..t.end {
                let alias = [[i, i + 1]];
                for changed in [
                    Interval {
                        ordinary: Some(&alias),
                        ..good()
                    },
                    Interval {
                        interrupts: Some(&alias),
                        ..good()
                    },
                    Interval {
                        dma: Some(&alias),
                        ..good()
                    },
                ] {
                    let r = project(t, &p, false, &[changed, good()]);
                    assert!(!r.established);
                    assert_eq!(
                        r.preserved_byte_mask,
                        ((1u64 << (t.end - t.base)) - 1) ^ (1u64 << (i - t.base))
                    );
                }
            }
            for changed in [
                Interval {
                    ordinary: None,
                    ..good()
                },
                Interval {
                    interrupts: None,
                    ..good()
                },
                Interval {
                    dma: None,
                    ..good()
                },
                Interval {
                    dma: Some(&[[21, 20]]),
                    ..good()
                },
            ] {
                let r = project(t, &p, false, &[good(), changed]);
                assert!(!r.established && r.preserved_byte_mask == 0);
            }
        }
    }
}

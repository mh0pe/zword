//! Compose the decoded save, wrapper and nonlocal restore symbolically.
//! This is a conditional transformer, not a new kind of closed call.
//! Unknown code between save and wrapper is deliberately outside its scope.
use super::super::mov;
use super::{Pair, Reader, Transfer, lifetime};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Value {
    AtSave(u8),
    AtWrapper(u8),
    Constant(u64),
    NonzeroStatus, // wrapper R0, except 0 becomes 1
}

#[derive(Debug, Serialize)]
struct Successor {
    pc: u64,
    // R0-R14 immediately after the comparison and conditional branch.
    registers: [Value; 15],
    negative_from_bit31: Value,
    zero: bool,
    carry: bool,
    overflow: bool,
}

impl Successor {
    fn after_cmp_zero(pc: u64, registers: [Value; 15], zero: bool) -> Self {
        Self {
            pc,
            negative_from_bit31: registers[0],
            registers,
            zero,
            carry: true,
            overflow: false,
        }
    }
}

#[derive(Debug, Serialize)]
struct StackWord {
    pc: u64,
    // Relative to SP at the start of this phase, not the other phase.
    below_sp: u16,
    value: Value,
    reload_pc: Option<u64>,
}

#[derive(Debug, Serialize)]
struct Alias {
    // Bit i is word i in address order. A scratch store before the
    // initializer can touch a slot without killing the later definition.
    touched: u16,
    overwritten: u16,
}

#[derive(Debug, Serialize)]
struct Phase {
    minimum_sp: u16,
    stack_words: Vec<StackWord>,
    // Complete for aligned, nonwrapping, flat word addresses only.
    // Missing keys rule out only these particular local stores.
    aliases_by_entry_sp: BTreeMap<u64, Alias>,
}

fn phase(
    slots: &[lifetime::Slot],
    minimum_sp: u16,
    stack_words: Vec<StackWord>,
    during_save: bool,
) -> Phase {
    let mut cases = BTreeMap::new();
    for w in &stack_words {
        for (index, slot) in slots.iter().enumerate() {
            // Solve SP - distance = frame + offset. Both addresses
            // are aligned, so disjointness is equivalent to inequality.
            let sp = slot.address + u64::from(w.below_sp);
            if sp < u64::from(minimum_sp) || sp > u64::from(u32::MAX) {
                continue;
            }
            let mask = 1u16 << index;
            let case = cases.entry(sp).or_insert(Alias {
                touched: 0,
                overwritten: 0,
            });
            case.touched |= mask;
            // Only compare instruction addresses inside the straight-line
            // save. All wrapper stores follow the entire completed save.
            if !during_save || w.pc > slot.store_pc {
                case.overwritten |= mask;
            }
        }
    }
    Phase {
        minimum_sp,
        stack_words,
        aliases_by_entry_sp: cases,
    }
}

#[derive(Debug, Serialize)]
pub(super) struct Summary {
    save_call: u64,
    required_save_r0: u64,
    prefix_if_executed: Option<super::prefix::Prefix>,
    wrapper: u64,
    mask_instruction: u64,
    status_store_before_mask: Option<u64>,
    save: Phase,
    resume: Phase,
    // Parallel to slots_if_completed. Includes the spare word.
    stored: Vec<Value>,
    // Slots in instruction order. Within a multiple transfer these
    // are address bindings, not a claim about bus scheduling.
    reload_order: Vec<usize>,
    initial: Successor,
    restored: Successor,
    scope: &'static str,
}

impl<F, G> Reader<F, G>
where
    F: Fn(u64, &mut [u8], bool) -> bool,
    G: Fn(u64, &[u8]) -> Option<u64>,
{
    pub(super) fn compose_transfer(
        &self,
        wrapper: u64,
        t: Transfer,
        pair: &Pair,
    ) -> Option<Summary> {
        use Value::{AtSave, AtWrapper, Constant, NonzeroStatus};
        // Do not infer the wrapper's access pattern from the save shape:
        // a wrapper can have a stack temporary even when a save does not.
        if wrapper & 1 != 0
            || wrapper >= 0xefff_ffe0
            || self.restore(wrapper)? != t
            || self.pair(pair.call, t)? != *pair
        {
            return None;
        }
        let (slots, _) = lifetime::layout(t, pair)?;
        let descending = pair.veneer.is_some();
        let (mask_call, depth, writes) = match (self.half(wrapper)?, descending) {
            (0xb500, false) => {
                let depth = 4 + 4 * (self.half(wrapper + 2)? & 127);
                let offset = 4 * (self.half(wrapper + 4)? & 255);
                let status = depth.checked_sub(offset)?;
                if status <= 4 {
                    return None;
                }
                (
                    wrapper + 6,
                    depth,
                    vec![
                        StackWord {
                            pc: wrapper,
                            below_sp: 4,
                            value: AtWrapper(14),
                            reload_pc: None,
                        },
                        StackWord {
                            pc: wrapper + 4,
                            below_sp: status,
                            value: AtWrapper(0),
                            reload_pc: Some(wrapper + 10),
                        },
                    ],
                )
            }
            (op, true) if op == mov(4, 0) => (wrapper + 2, 0, Vec::new()),
            _ => return None,
        };
        let link = Constant(pair.saved_link);
        let mut normal: [Value; 15] = std::array::from_fn(|r| AtSave(r as u8));
        let mut resume: [Value; 15] = std::array::from_fn(|r| AtWrapper(r as u8));
        normal[0] = Constant(0);
        normal[14] = link;
        let scratch = if descending {
            normal[1] = Constant(t.end);
            normal[12] = Constant(pair.save | 1);
            resume[12] = Constant(t.restore | 1);
            vec![
                StackWord {
                    pc: pair.save + 10,
                    below_sp: 8,
                    value: Constant(t.end - 4),
                    reload_pc: Some(pair.save + 16),
                },
                StackWord {
                    pc: pair.save + 10,
                    below_sp: 4,
                    value: link,
                    reload_pc: Some(pair.save + 16),
                },
            ]
        } else {
            normal[12] = AtSave(13);
            Vec::new()
        };
        let mut stored = Vec::with_capacity(slots.len());
        for slot in &slots {
            stored.push(match slot.register {
                Some(14) => link,
                Some(r) => AtSave(r),
                None => Constant(t.end - 4),
            });
        }
        let mut reload_order: Vec<_> = (0..slots.len()).collect();
        reload_order.sort_by_key(|&i| (slots[i].load_pc, slots[i].address));
        for &i in &reload_order {
            if let Some(register) = slots[i].register {
                resume[usize::from(register)] = stored[i];
            }
        }
        // IP holds the reloaded stack pointer in the ascending layout.
        // Its continuation overwrites the just-restored R4 before CMP.
        resume[0] = NonzeroStatus;
        resume[1] = AtWrapper(0);
        if !descending {
            resume[12] = resume[13];
            normal[4] = normal[0];
            resume[4] = resume[0];
        }
        Some(Summary {
            save_call: pair.call,
            required_save_r0: t.base,
            prefix_if_executed: self.resume_prefix(pair.restored_successor, t, descending),
            wrapper,
            mask_instruction: self.call(mask_call)?,
            status_store_before_mask: writes.get(1).map(|w| w.pc),
            save: phase(&slots, u16::from(pair.scratch_below_sp), scratch, true),
            resume: phase(&slots, depth, writes, false),
            stored,
            reload_order,
            initial: Successor::after_cmp_zero(pair.initial_successor, normal, true),
            restored: Successor::after_cmp_zero(pair.restored_successor, resume, false),
            scope: "GPR and CMP NZCV at the two successors. Requires the decoded setup and R0 == required_save_r0 at each save BL, stable code and literals, unpredicated entry, successful accesses, a disjoint aligned stack, no interference and the same live saved words. Recheck inputs and generation on reentry. nonzero_status is wrapper R0 or 1 if zero. Excludes earlier forwarding calls. CPSID alone cannot exclude writers. Optional prefix records accesses through the phase store, including a fresh word sample and a low status byte store only on a zero guard. Local alias cases assume flat aligned nonwrapping addresses. No claim about later calls or reuse.",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::BX_LR;
    use super::*;
    use crate::analysis::ArmMode;
    const FRAME: u64 = 0x20001000;

    fn write(mem: &mut [u8], at: usize, words: &[u16]) {
        for (i, word) in words.iter().enumerate() {
            mem[at + 2 * i..at + 2 * i + 2].copy_from_slice(&word.to_le_bytes());
        }
    }

    fn example(descending: bool) -> [u8; 256] {
        let mut m = [0; 256];
        write(&mut m, 0x70, &[0xb672, BX_LR]);
        if descending {
            // Save through an IP veneer, then restore through a different one.
            write(
                &mut m,
                0x18,
                &[0xf241, 0, 0xf2c2, 0, 0xf000, 0xf82e, 0x2800, 0xd008],
            );
            write(&mut m, 0x80, &[0xf240, 0x0ca1, 0xf2c0, 0x0c00, 0x4760]);
            write(
                &mut m,
                0xa0,
                &[
                    0xe8a0, 0x4f00, 0xc0f0, 0xf840, 0xdb04, 0xb501, 0xf3af, 0x8000, 0xe8bd, 0x4002,
                    0xc101, 0x2000, BX_LR,
                ],
            );
            write(
                &mut m,
                0x40,
                &[
                    0x4604, 0xf000, 0xf815, 0xf241, 0, 0x4621, 0xf2c2, 0, 0xf000, 0xf81e,
                ],
            );
            write(&mut m, 0x90, &[0xf240, 0x0cc1, 0xf2c0, 0x0c00, 0x4760]);
            write(
                &mut m,
                0xc0,
                &[
                    0xf100, 0x082c, 0x460c, 0xf858, 0x0d04, 0xf3af, 0x8000, 0xf858, 0x0d04, 0x4685,
                    0x0020, 0xbf08, 0x2001, 0xe938, 0x00f0, 0xe918, 0x4f00, BX_LR,
                ],
            );
        } else {
            write(
                &mut m,
                0x1e,
                &[0x4810, 0xf000, 0xf82e, 0x4604, 0x2800, 0xd108],
            );
            write(&mut m, 0x60, &[0x1000, 0x2000]);
            write(&mut m, 0x80, &[0x46ec, 0xe8a0, 0x5ff0, 0xf04f, 0, BX_LR]);
            write(
                &mut m,
                0x40,
                &[
                    0xb500, 0xb087, 0x9005, 0xf000, 0xf813, 0x9905, 0x4804, 0xf000, 0xf837,
                ],
            );
            write(
                &mut m,
                0xc0,
                &[0xe8b0, 0x5ff0, 0x46e5, 0x0008, 0xbf08, 0x2001, BX_LR],
            );
        }
        m
    }

    fn run(m: &[u8]) -> Option<Summary> {
        let r = Reader {
            read: |pc, dst: &mut [u8], _: bool| {
                let i = pc as usize;
                let Some(v) = m.get(i..i + dst.len()) else {
                    return false;
                };
                dst.copy_from_slice(v);
                true
            },
            bl: |pc, bytes: &[u8]| {
                let (target, mode) = crate::arm32::direct_call(ArmMode::Thumb, bytes, pc)?;
                (mode == ArmMode::Thumb).then_some(target)
            },
        };
        let t = r.restore(0x40)?;
        let pair = r.pair(0x20, t)?;
        r.compose_transfer(0x40, t, &pair)
    }

    #[test]
    fn thumb_resume_transfer_compares_after_register_replacement() {
        use Value::{AtSave, AtWrapper, Constant, NonzeroStatus};
        for descending in [false, true] {
            let t = run(&example(descending)).unwrap();
            assert_eq!(t.mask_instruction, 0x70);
            assert!(t.initial.zero && !t.restored.zero);
            assert!(t.restored.carry && !t.restored.overflow);
            assert_eq!(t.restored.negative_from_bit31, NonzeroStatus);
            assert_eq!(
                t.initial.registers[4],
                if descending { AtSave(4) } else { Constant(0) }
            );
            assert_eq!(t.restored.registers[0], NonzeroStatus);
            assert_eq!(t.restored.registers[1], AtWrapper(0));
            assert_eq!(t.restored.registers[2], AtWrapper(2));
            assert_eq!(
                t.restored.registers[4],
                if descending { AtSave(4) } else { NonzeroStatus }
            );
            assert_eq!(
                t.restored.registers[12],
                if descending {
                    Constant(0xc1)
                } else {
                    AtSave(13)
                }
            );
            assert_eq!(t.restored.registers[13], AtSave(13));
            assert_eq!(t.restored.registers[14], Constant(0x25));
            assert_eq!(t.initial.pc, if descending { 0x3a } else { 0x2a });
            assert_eq!(t.restored.pc, if descending { 0x28 } else { 0x3c });
            if descending {
                assert_eq!(t.reload_order, [10, 9, 5, 6, 7, 8, 0, 1, 2, 3, 4]);
                assert_eq!(t.stored[10], Constant(FRAME + 40));
            }
        }
    }

    #[test]
    fn thumb_resume_aliases_depend_on_phase_and_actual_stack_offset() {
        let d = run(&example(true)).unwrap();
        assert!(d.resume.aliases_by_entry_sp.is_empty());
        let map = d.save.aliases_by_entry_sp;
        assert_eq!(map[&(FRAME + 8)].overwritten, 3);
        assert_eq!(map[&(FRAME + 48)].touched, 1 << 10);
        assert_eq!(map[&(FRAME + 48)].overwritten, 0);
        assert_eq!(map[&(FRAME + 44)].overwritten, 1 << 9);
        let mut m = example(false);
        let a = run(&m).unwrap();
        assert!(a.save.aliases_by_entry_sp.is_empty());
        assert_eq!(a.resume.minimum_sp, 32);
        assert_eq!(a.resume.aliases_by_entry_sp[&(FRAME + 12)].overwritten, 5);
        write(&mut m, 0x44, &[0x9001]);
        assert!(run(&m).is_none());
        write(&mut m, 0x4a, &[0x9901]);
        let b = run(&m).unwrap();
        assert_eq!(b.resume.aliases_by_entry_sp[&(FRAME + 12)].overwritten, 4);
        assert_eq!(b.resume.aliases_by_entry_sp[&(FRAME + 28)].overwritten, 65);
    }

    #[test]
    fn thumb_resume_rejects_modified_stores_reloads_mask_and_status() {
        for (descending, sites) in [
            (
                true,
                &[
                    0x40, 0x4a, 0x70, 0xaa, 0xb2, 0xb4, 0xc6, 0xd2, 0xd6, 0xda, 0xe2,
                ][..],
            ),
            (
                false,
                &[
                    0x40, 0x44, 0x4a, 0x70, 0x82, 0xc2, 0xc4, 0xc6, 0xc8, 0xca, 0xcc,
                ][..],
            ),
        ] {
            for &at in sites {
                let mut m = example(descending);
                m[at] ^= 1;
                assert!(run(&m).is_none(), "{descending} {at:x}");
            }
        }
    }

    #[test]
    fn thumb_resume_reentry_requires_the_setup_again() {
        let mut m = example(false);
        write(&mut m, 0x28, &[0xd1fa]); // BNE to BL, skipping the LDR
        let s = run(&m).unwrap();
        assert_eq!(s.restored.pc, s.save_call);
        assert_eq!(s.restored.registers[0], Value::NonzeroStatus);
        assert_eq!(s.required_save_r0, FRAME);
        assert!(s.prefix_if_executed.is_none());
        write(&mut m, 0x28, &[0xd1f9]);
        assert_eq!(run(&m).unwrap().restored.pc, 0x1e);
    }

    #[test]
    fn thumb_resume_uses_nonwrapping_stacks_and_counts_same_value_writes() {
        let s = run(&example(true)).unwrap();
        let hit = &s.save.aliases_by_entry_sp[&(FRAME + 20)];
        assert_eq!((hit.touched, hit.overwritten), (0x18, 0x18));
        assert_eq!(s.save.stack_words[1].value, s.stored[4]);
        let mut m = example(false);
        write(&mut m, 0x60, &[4, 0]);
        let low = run(&m).unwrap().resume.aliases_by_entry_sp;
        assert!(!low.contains_key(&28));
        assert_eq!(low[&32].overwritten, 0x50);
        write(&mut m, 0x60, &[0xffd4, 0xffff]);
        let high = run(&m).unwrap().resume.aliases_by_entry_sp;
        assert_eq!(high.keys().next_back(), Some(&0xffff_fffc));
        assert_eq!(high[&0xffff_fffc].overwritten, 0x280);
    }
}

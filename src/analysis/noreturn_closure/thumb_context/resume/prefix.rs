//! Following a nonlocal transfer, follow only checked leaf calls and one
//! conditional byte store. No facts about calls beyond the phase store.
use super::super::{BX_LR, mov};
use super::{Reader, Transfer};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
struct StackSample {
    pc: u64,
    offset: u64,
    // A store here can invalidate a frame after it has been consumed.
    aliased_slot_by_restored_sp: BTreeMap<u64, usize>,
}

impl StackSample {
    fn new(t: Transfer, pc: u64, offset: u64) -> Self {
        let aliased_slot_by_restored_sp = (t.base..t.end)
            .step_by(4)
            .enumerate()
            .filter_map(|(slot, addr)| Some((addr.checked_sub(offset)?, slot)))
            .collect();
        Self {
            pc,
            offset,
            aliased_slot_by_restored_sp,
        }
    }
}

/// Ordered projection. Successful accesses, stable code and literal reads
/// are prerequisites. The sample is one fresh word. The guard is a fresh
/// byte. Only a zero guard writes the low byte of the normalized status.
/// The final byte write is taken on both paths. Alias offsets are local
/// flat-address intersections only.
#[derive(Debug, Serialize)]
pub(super) struct Prefix {
    mask_call: u64,
    mask: u64,
    sample_call: u64,
    sample: u64,
    sample_read_pc: u64,
    sample_address: u64,
    guard_pc: u64,
    guard_address: u64,
    status_if_zero_pc: u64,
    status_address: u64,
    status_alias_byte: Option<u64>,
    stack_sample: Option<StackSample>,
    phase_pc: u64,
    phase_address: u64,
    phase_value: u8,
    phase_alias_byte: Option<u64>,
    stop: u64,
}

impl<F, G> Reader<F, G>
where
    F: Fn(u64, &mut [u8], bool) -> bool,
    G: Fn(u64, &[u8]) -> Option<u64>,
{
    fn prefix_literal(&self, pc: u64, reg: u16) -> Option<u64> {
        let op = self.half(pc)?;
        if op >> 8 != (0x48 | reg) {
            return None;
        }
        let at = ((pc + 4) & !3) + 4 * u64::from(op & 255);
        let mut data = [0u8; 4];
        (at <= u64::from(u32::MAX) - 3 && (self.read)(at, &mut data, false))
            .then(|| u64::from(u32::from_le_bytes(data)))
    }

    pub(super) fn resume_prefix(
        &self,
        start: u64,
        t: Transfer,
        descending: bool,
    ) -> Option<Prefix> {
        if start & 1 != 0 || start >= 0xefff_ffc0 {
            return None;
        }
        let mask_call = if descending {
            self.require(start, mov(5, 0))?;
            start + 2
        } else {
            start
        };
        let sample_call = mask_call + 4;
        let mask = self.call(mask_call)?;
        let sample = self.call(sample_call)?;
        if mask >= 0xefff_fffc || sample >= 0xefff_fff0 {
            return None;
        }
        self.wide(mask, 0xb672, BX_LR)?;
        let p = sample_call + 4;
        let (
            sample_read_pc,
            sample_address,
            guard_pc,
            guard_address,
            status_if_zero_pc,
            status_address,
            stack_sample,
            phase_pc,
            phase_address,
            phase_value,
        ) = if descending {
            let address = self.split(sample, sample + 4, 0)?;
            self.wide(sample + 8, 0x6800, BX_LR)?; // LDR r0,[r0]
            let guard = self.split(p, p + 8, 7)?;
            let status = self.split(p + 4, p + 12, 6)?;
            self.require(p + 16, mov(4, 0))?;
            let value = self.half(p + 18)?;
            if value >> 8 != 0x20 {
                return None;
            }
            self.require(p + 20, 0x7839)?; // LDRB r1,[r7]
            self.split(p + 22, p + 26, 2)?;
            self.require(p + 30, 0x2900)?;
            self.immediate(p + 32, 0xf240, 1)?;
            self.wide(p + 36, 0xbf08, 0x7035)?; // IT EQ / STRBEQ r5,[r6]
            self.require(p + 40, 0x7038)?; // STRB r0,[r7]
            (
                sample + 8,
                address,
                p + 20,
                guard,
                p + 38,
                status,
                None,
                p + 40,
                guard,
                value as u8,
            )
        } else {
            let base = self.prefix_literal(sample, 3)?;
            let load = self.half(sample + 2)?;
            if load & !0x07c0 != 0x6818 {
                return None;
            } // LDR r0,[r3,#imm]
            self.require(sample + 4, BX_LR)?;
            let address = base + 4 * u64::from((load >> 6) & 31);
            let r3 = self.prefix_literal(p, 3)?;
            let read = self.half(p + 2)?;
            let write = self.half(p + 8)?;
            if read & !0x07c0 != 0x781a || write & !0x07c0 != 0x701c {
                return None;
            }
            let guard = r3 + u64::from((read >> 6) & 31);
            let status = r3 + u64::from((write >> 6) & 31);
            self.require(p + 6, 0xb902)?; // CBNZ r2 skips exactly STRB r4
            let r4 = self.prefix_literal(p + 10, 4)?;
            let (stack, q) = match self.half(p + 4)? {
                op if op == mov(1, 0) => {
                    let str = self.half(p + 12)?;
                    if str >> 8 != 0x91 {
                        return None;
                    }
                    (
                        Some(StackSample::new(t, p + 12, 4 * u64::from(str & 255))),
                        p + 14,
                    )
                }
                op if op == mov(5, 0) => (None, p + 12),
                _ => return None,
            };
            let value = self.half(q)?;
            let store = self.half(q + 2)?;
            if value >> 8 != 0x23 || store & !0x07c0 != 0x7023 {
                return None;
            }
            let phase = r4 + u64::from((store >> 6) & 31);
            (
                sample + 2,
                address,
                p + 2,
                guard,
                p + 8,
                status,
                stack,
                q + 2,
                phase,
                value as u8,
            )
        };
        if sample_address & 3 != 0
            || sample_address > u64::from(u32::MAX) - 3
            || guard_address > u64::from(u32::MAX)
            || status_address > u64::from(u32::MAX)
            || phase_address > u64::from(u32::MAX)
        {
            return None;
        }
        let hit = |addr: u64| addr.checked_sub(t.base).filter(|_| addr < t.end);
        Some(Prefix {
            mask_call,
            mask,
            sample_call,
            sample,
            sample_read_pc,
            sample_address,
            guard_pc,
            guard_address,
            status_if_zero_pc,
            status_address,
            status_alias_byte: hit(status_address),
            stack_sample,
            phase_pc,
            phase_address,
            phase_value,
            phase_alias_byte: hit(phase_address),
            stop: phase_pc + 2,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn decode(m: &[u16], descending: bool) -> Option<Prefix> {
        let bytes: Vec<_> = m.iter().flat_map(|v| v.to_le_bytes()).collect();
        let r = Reader {
            read: |at: u64, buf: &mut [u8], _: bool| {
                let i = at as usize;
                let Some(data) = bytes.get(i..i + buf.len()) else {
                    return false;
                };
                buf.copy_from_slice(data);
                true
            },
            // Supply two known call destinations. Pair tests exercise the BL decoder.
            bl: |pc: u64, _: &[u8]| match pc - if descending { 2 } else { 0 } {
                0 => Some(64),
                4 => Some(72),
                _ => None,
            },
        };
        r.resume_prefix(
            0,
            Transfer {
                restore: 0x300,
                base: 0x2000,
                end: if descending { 0x202c } else { 0x2028 },
                sp: 0x2020,
                lr: 0x2024,
            },
            descending,
        )
    }
    #[test]
    fn thumb_resume_spill_after_restore_invalidates_slots_for_reuse() {
        let mut m = [0u16; 48];
        m[32..34].copy_from_slice(&[0xb672, BX_LR]);
        m[36..39].copy_from_slice(&[0x4b01, 0x6898, BX_LR]);
        m[40] = 0x6000;
        m[42] = 0x2000;
        m[4..13].copy_from_slice(&[
            0x4b12,
            0x785a,
            mov(1, 0),
            0xb902,
            0x709c,
            0x4c10,
            0x9102,
            0x2307,
            0x7063,
        ]);
        let a = decode(&m, false).unwrap();
        assert_eq!(a.sample_address, 0x6008);
        assert_eq!(a.status_alias_byte, Some(2));
        assert_eq!(a.phase_alias_byte, Some(1));
        assert_eq!(a.phase_value, 7);
        let spill = a.stack_sample.unwrap();
        assert_eq!(spill.aliased_slot_by_restored_sp[&0x2004], 3);
        assert_eq!(spill.aliased_slot_by_restored_sp.len(), 10);
        assert_eq!(a.stop, 26);
        for i in [5, 7, 8, 10, 12, 32, 37, 38] {
            let mut broken = m;
            broken[i] ^= if i == 10 { 0x100 } else { 1 };
            assert!(decode(&broken, false).is_none(), "{i}");
        }
        m[6] = mov(5, 0);
        m[10] = 0x2307;
        m[11] = 0x7063;
        assert!(decode(&m, false).unwrap().stack_sample.is_none());
        m[40] = 0xfffc;
        m[41] = 0xffff;
        assert!(decode(&m, false).is_none());
    }
    #[test]
    fn thumb_resume_checks_predication_and_decodes_absolute_writes() {
        let mut m = [0u16; 48];
        m[0] = mov(5, 0);
        m[32..34].copy_from_slice(&[0xb672, BX_LR]);
        m[36..42].copy_from_slice(&[0xf244, 0, 0xf2c0, 0, 0x6800, BX_LR]);
        m[5..26].copy_from_slice(&[
            0xf242,
            0x0700,
            0xf242,
            0x0601,
            0xf2c0,
            0x0700,
            0xf2c0,
            0x0600,
            mov(4, 0),
            0x200a,
            0x7839,
            0xf240,
            0x0200,
            0xf2c0,
            0x0200,
            0x2900,
            0xf240,
            0x0100,
            0xbf08,
            0x7035,
            0x7038,
        ]);
        let a = decode(&m, true).unwrap();
        assert_eq!(a.sample_address, 0x4000);
        assert_eq!(a.status_alias_byte, Some(1));
        assert_eq!(a.phase_alias_byte, Some(0));
        assert_eq!(a.phase_value, 10);
        assert_eq!(a.stop, 52);
        for i in [0, 13, 15, 20, 23, 24, 25, 40, 41] {
            let mut bad = m;
            bad[i] ^= 1;
            assert!(decode(&bad, true).is_none(), "{i}");
        }
    }
}

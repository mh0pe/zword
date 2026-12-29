//! Resolve JR/JALR using low-32-bit facts at the transfer, before its delay slot.
//! Only the exact pass supplies control-flow proofs. A memory load can *never*
//! justify a fixed edge. Snapshot cells and bounded switches are replay hints.
use super::*;
const MAX_CASES: u32 = 256;
const HISTORY: usize = 48;

fn word(image: &Image, at: u32) -> Option<u32> {
    Some(u32::from_le_bytes(
        image.bytes(at)?.get(..4)?.try_into().ok()?,
    ))
}

fn target_reg(image: &Image, pc: u32) -> Option<usize> {
    if pc & 3 != 0 {
        return None;
    }
    let w = word(image, pc)?;
    // JR rs (except the regular return), JALR ra,rs or JALR zero,rs.
    if !matches!(w & !(31 << 21), 8 | 9 | 0xf809) {
        return None;
    }
    let r = ((w >> 21) & 31) as usize;
    (r != 0 && r != 31).then_some(r)
}

fn valid(image: &Image, pc: u32) -> bool {
    pc != 0 && pc & 3 == 0 && image.bytes(pc).is_some_and(|b| lift(b, pc).is_ok())
}

// Propagate modulo-2^32 arithmetic only. Because the EE has 32-bit addresses,
// the high 32 bits of a scalar do not affect these operations' address result.
// Unknown inputs and potentially conditional writes invalidate the destination.
fn trace(image: &Image, pc: u32, path: &[u32], hints: bool) -> Option<Vec<u32>> {
    let target = target_reg(image, pc)?;
    let mut values: [Vec<u32>; 32] = std::array::from_fn(|_| Vec::new());
    values[0].push(0);
    let mut prior = None;
    let mut memory_sources = 0u32;
    let mut next = None;
    for &at in path.iter().take(HISTORY).rev() {
        if at & 3 != 0 || next.is_some_and(|addr| addr != at) {
            return None;
        }
        next = Some(at.checked_add(4)?);
        let w = word(image, at)?;
        let op = w >> 26;
        let x = ((w >> 21) & 31) as usize;
        let t = ((w >> 16) & 31) as usize;
        let d = ((w >> 11) & 31) as usize;
        let sh = (w >> 6) & 31;
        let f = w & 63;
        let imm = w as i16 as i32 as u32;
        let ui = w & 0xffff;
        let step = lift(image.bytes(at)?, at).ok()?;
        if !matches!(step.flow, Flow::Next) {
            // For candidate discovery only, recognize an immediately preceding
            // SLTIU tmp,index,N / BEQ tmp,zero,default range guard. Never
            // interpret a branch-likely slot as executed on the untaken path.
            if hints
                && op == 4
                && t == 0
                && x != 0
                && let Some((index, test, n)) = prior
                && x == test
                && index != 0
                && index != test
                && (1..=MAX_CASES).contains(&n)
            {
                values[index] = (0..n).collect();
                memory_sources &= !bits(index as u32);
                prior = None;
                continue;
            }
            // Ordinary BEQ/BNE has a non-annulled delay slot. A fallthrough
            // can retain a previously loaded callback. This is a snapshot
            // hint only; do not turn it into a static binding.
            if hints && matches!(op, 4 | 5) && x != t {
                prior = None;
                continue;
            }
            return None;
        }
        prior = (op == 11).then_some((x, t, imm));
        let lhs = &values[x];
        let rhs = &values[t];
        let mut result = Vec::new();
        let mut writes = step.writes;
        let mut from_memory = (step.reads & memory_sources) != 0;
        match op {
            15 if x == 0 => result.push(ui << 16),
            9 | 25 => result.extend(lhs.iter().map(|a| a.wrapping_add(imm))),
            12 if hints && lhs.is_empty() && ui < MAX_CASES => {
                result.extend((0..=ui).filter(|n| n & !ui == 0));
            }
            12 => result.extend(lhs.iter().map(|a| a & ui)),
            13 => result.extend(lhs.iter().map(|a| a | ui)),
            14 => result.extend(lhs.iter().map(|a| a ^ ui)),
            0 if x == 0 && matches!(f, 0 | 0x38) => result.extend(rhs.iter().map(|a| a << sh)),
            0 if x == 0 && f == 2 => result.extend(rhs.iter().map(|a| a >> sh)),
            0 if x == 0 && f == 3 => result.extend(rhs.iter().map(|&a| ((a as i32) >> sh) as u32)),
            0 if matches!(f, 10 | 11) => writes |= bits(d as u32),
            0 if matches!(f, 0x21 | 0x23..=0x27 | 0x2d | 0x2f) => {
                if lhs.len() * rhs.len() > MAX_CASES as usize {
                    return None;
                }
                for &a in lhs {
                    for &b in rhs {
                        result.push(match f {
                            0x21 | 0x2d => a.wrapping_add(b),
                            0x23 | 0x2f => a.wrapping_sub(b),
                            0x24 => a & b,
                            0x25 => a | b,
                            0x26 => a ^ b,
                            _ => !(a | b),
                        });
                    }
                }
            }
            35 | 39 | 55 if hints => {
                for &base in lhs {
                    let addr = base.wrapping_add(imm);
                    let width = if op == 55 { 8 } else { 4 };
                    if addr & (width - 1) != 0 || image.bytes(addr)?.len() < width as usize {
                        return None;
                    }
                    result.push(word(image, addr)?);
                    from_memory = true;
                }
            }
            _ => {}
        }
        if writes.count_ones() > 1 {
            return None;
        }
        if writes != 0 {
            memory_sources &= !writes;
            if from_memory && !result.is_empty() {
                memory_sources |= writes;
            }
            values[writes.trailing_zeros() as usize] = result;
        }
    }
    if next != Some(pc) || (hints && memory_sources & bits(target as u32) == 0) {
        return None;
    }
    let mut out = std::mem::take(&mut values[target]);
    out.sort_unstable();
    out.dedup();
    (!out.is_empty() && out.iter().all(|&v| valid(image, v))).then_some(out)
}

/// Predecessors must be the actual straight-line path in nearest-first order.
/// The caller is responsible for checking every incoming path, including
/// additional entry points discovered while expanding the graph.
pub fn resolve_path(img: &Image, pc: u32, predecessors: &[u32]) -> Option<u32> {
    let v = trace(img, pc, predecessors, false)?;
    (v.len() == 1).then(|| v[0])
}

/// Keep runtime dispatch dynamic: mutable file bytes provide candidates, not
/// immutable bindings. Accept only complete, aligned, decodable target sets.
pub fn candidates(img: &Image, pc: u32, predecessors: &[u32]) -> Vec<u32> {
    if let Some(known) = trace(img, pc, predecessors, true) {
        return known;
    }
    // A straight-line list often ends at the branch guarding a lookup or
    // its delay slot. Extend across a single adjacent BEQ/BNE fallthrough.
    // Require the whole chain to be contiguous and reject unsupported words.
    let mut path: Vec<u32> = predecessors.iter().take(HISTORY).copied().collect();
    let mut crossed_branch = false;
    for depth in 0..12 {
        let Some(addr) = path.last().copied().unwrap_or(pc).checked_sub(4) else {
            break;
        };
        let Some(w) = word(img, addr) else { break };
        if matches!(w >> 26, 4 | 5) {
            if crossed_branch || depth > 1 {
                break;
            }
            crossed_branch = true;
        } else if depth >= 1 && !crossed_branch {
            break;
        }
        path.push(addr);
        if crossed_branch && let Some(set) = trace(img, pc, &path, true) {
            return set;
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(words: &[u32]) -> Image {
        Image {
            entry: 0x1000,
            sections: vec![(0x1000, words.iter().flat_map(|w| w.to_le_bytes()).collect())],
            symbols: Default::default(),
        }
    }
    #[test]
    fn exact_paths_require_known_target_and_contiguous_history() {
        let img = fixture(&[
            0x3c190000, 0x27391010, 0x0320f809, 0x24190000, 0x03e00008, 0,
        ]);
        assert_eq!(resolve_path(&img, 0x1008, &[0x1004, 0x1000]), Some(0x1010));
        assert_eq!(resolve_path(&img, 0x1008, &[0x1004]), None);
        assert_eq!(resolve_path(&img, 0x1008, &[0x1000]), None);
        let unrelated = fixture(&[0x8c021010, 0x24191010, 0x0320f809, 0, 0x03e00008, 0]);
        assert!(candidates(&unrelated, 0x1008, &[0x1004, 0x1000]).is_empty());
        assert_eq!(
            resolve_path(&unrelated, 0x1008, &[0x1004, 0x1000]),
            Some(0x1010)
        );
        let clobber = fixture(&[0x24191010, 0x0085c80a, 0x0320f809, 0, 0x03e00008, 0]);
        assert_eq!(resolve_path(&clobber, 0x1008, &[0x1004, 0x1000]), None);
    }
    #[test]
    fn table_entries_are_only_candidates() {
        let img = fixture(&[
            0x2c830002, 0x10600007, 0x00042080, 0x8c991018, 0x03200008, 0, 0x1020, 0x1028,
            0x03e00008, 0, 0x03e00008, 0,
        ]);
        let path = [0x100c, 0x1008, 0x1004, 0x1000];
        assert_eq!(resolve_path(&img, 0x1010, &path), None);
        assert_eq!(candidates(&img, 0x1010, &path), vec![0x1020, 0x1028]);
        assert_eq!(candidates(&img, 0x1010, &path[..1]), vec![0x1020, 0x1028]);
        let cell = fixture(&[0x8c19100c, 0x0320f809, 0, 0x1010, 0x03e00008, 0]);
        assert_eq!(resolve_path(&cell, 0x1004, &[0x1000]), None);
        assert_eq!(candidates(&cell, 0x1004, &[0x1000]), vec![0x1010]);
        // Constructor-style load, sentinel check, register copy and JALR.
        let callback = fixture(&[
            0x3c020000, 0x24421020, 0x2403ffff, 0x8c44fffc, 0x10830003, 0x2450fffc, 0x0080182d,
            0x102b, 0x0060f809, 0, 0x03e00008, 0,
        ]);
        // The cell in this control is in the instruction stream. A misaligned
        // word at 0x101c must invalidate the candidate if encountered.
        assert!(candidates(&callback, 0x1020, &[0x101c, 0x1018]).is_empty());
        let callback = fixture(&[
            0x3c020000, 0x2442102c, 0x2403ffff, 0x8c44fffc, 0x10830003, 0x2450fffc, 0x0080182d,
            0x2411ffff, 0x0060f809, 0, 0x102c, 0x03e00008, 0,
        ]);
        assert_eq!(
            candidates(&callback, 0x1020, &[0x101c, 0x1018]),
            vec![0x102c]
        );
        let bad = fixture(&[0x8c19100c, 0x0320f809, 0, 0x1011, 0x03e00008, 0]);
        assert!(candidates(&bad, 0x1004, &[0x1000]).is_empty());
    }
}

/// Resolve a conditional branch from *full* 64-bit operands, never a truncated
/// target-address projection. The driver must check every incoming path and
/// issue (or annul for an untaken likely branch) the original slot afterwards.
pub fn branch_taken(img: &Image, pc: u32, predecessors: &[u32]) -> Option<bool> {
    if pc & 3 != 0 {
        return None;
    }
    let branch = word(img, pc)?;
    let op = branch >> 26;
    let r = ((branch >> 21) & 31) as usize;
    let t = ((branch >> 16) & 31) as usize;
    if !matches!(op,1|4..=7|20..=23) {
        return None;
    }
    if matches!(op, 4 | 5 | 20 | 21) && r == t {
        return Some(op & 1 == 0);
    }
    let mut regs = [None::<u64>; 32];
    regs[0] = Some(0);
    let mut next = None;
    let sx = |x: u32| x as i32 as i64 as u64;
    for &at in predecessors.iter().take(HISTORY).rev() {
        if at & 3 != 0 || next.is_some_and(|addr| addr != at) {
            return None;
        }
        next = Some(at.checked_add(4)?);
        let w = word(img, at)?;
        let step = lift(img.bytes(at)?, at).ok()?;
        if !matches!(step.flow, Flow::Next) {
            return None;
        }
        let rs = ((w >> 21) & 31) as usize;
        let rt = ((w >> 16) & 31) as usize;
        let x = regs[rs];
        let y = regs[rt];
        let imm = w as i16 as i64 as u64;
        let ui = (w & 65535) as u64;
        let funct = w & 63;
        let mut writes = step.writes;
        let value = match w >> 26 {
            15 if rs == 0 => Some(sx(w << 16)),
            9 => x.map(|a| sx(a.wrapping_add(imm) as u32)),
            25 => x.map(|a| a.wrapping_add(imm)),
            12 => x.map(|a| a & ui),
            13 => x.map(|a| a | ui),
            14 => x.map(|a| a ^ ui),
            10 => x.map(|a| u64::from((a as i64) < (imm as i64))),
            11 => x.map(|a| u64::from(a < imm)),
            0 if matches!(funct, 10 | 11) => {
                // MOVN/MOVZ may overwrite even though the ABI mask records
                // only unconditional writes.
                writes |= bits((w >> 11) & 31);
                None
            }
            0 if matches!(funct, 0x21 | 0x23..=0x27 | 0x2d | 0x2f) => {
                x.zip(y).map(|(a, b)| match funct {
                    0x21 => sx(a.wrapping_add(b) as u32),
                    0x23 => sx(a.wrapping_sub(b) as u32),
                    0x24 => a & b,
                    0x25 => a | b,
                    0x26 => a ^ b,
                    0x27 => !(a | b),
                    0x2d => a.wrapping_add(b),
                    _ => a.wrapping_sub(b),
                })
            }
            _ => None,
        };
        if writes.count_ones() > 1 {
            return None;
        }
        if writes != 0 {
            regs[writes.trailing_zeros() as usize] = value
        }
    }
    if next.is_some_and(|addr| addr != pc) {
        return None;
    }
    let lhs = regs[r]?;
    match op {
        4 | 20 => Some(lhs == regs[t]?),
        5 | 21 => Some(lhs != regs[t]?),
        6 | 22 if t == 0 => Some((lhs as i64) <= 0),
        7 | 23 if t == 0 => Some((lhs as i64) > 0),
        1 if t <= 3 => Some(((lhs as i64) < 0) == (t & 1 == 0)),
        _ => None,
    }
}

#[cfg(test)]
mod branch_tests {
    use super::*;
    fn fold(code: &[u32], pred: &[u32]) -> Option<bool> {
        let image = Image {
            entry: 0x1000,
            sections: vec![(0x1000, code.iter().flat_map(|x| x.to_le_bytes()).collect())],
            symbols: Default::default(),
        };
        branch_taken(&image, 0x1000 + 4 * (code.len() as u32 - 1), pred)
    }
    #[test]
    fn null_weak_call_is_unreachable_only_on_the_proven_path() {
        let words = [0x3c020000, 0x24420000, 0x10400004];
        assert_eq!(fold(&words, &[0x1004, 0x1000]), Some(true));
        assert_eq!(fold(&words, &[0x1004]), None);
        assert_eq!(fold(&words, &[0x1000]), None);
        assert_eq!(
            fold(&[0x3c020001, 0x24420000, 0x10400004], &[0x1004, 0x1000]),
            Some(false)
        );
        assert_eq!(
            fold(&[0x3c020000, 0x0085100b, 0x10400004], &[0x1004, 0x1000]),
            None
        );
        assert_eq!(fold(&[0x8c020000, 0x10400004], &[0x1000]), None);
        assert_eq!(fold(&[0x54840001], &[]), Some(false));
    }
    #[test]
    fn signed_high_bits_are_not_truncated() {
        // LUI 0x8000 sign extends, then DADDU creates a nonzero multiple of 2^32.
        assert_eq!(
            fold(&[0x3c028000, 0x0042102d, 0x10400004], &[0x1004, 0x1000]),
            Some(false)
        );
        assert_eq!(
            fold(&[0x3c028000, 0x00421021, 0x10400004], &[0x1004, 0x1000]),
            Some(true)
        );
    }
}

/// Runtime evidence only, not a target proof. Trace the register sampled at
/// JR/JALR (before its delay slot) backwards to an aligned 32-bit pointer load.
/// The base register names its value at that load, not its value at the call.
pub fn callback_slot(img: &Image, pc: u32, predecessors: &[u32]) -> Option<(u32, u32, i32)> {
    let mut target = target_reg(img, pc)? as u32;
    let mut next = pc;
    for &at in predecessors.iter().take(HISTORY) {
        if at.checked_add(4) != Some(next) {
            return None;
        }
        next = at;
        let step = lift(img.bytes(at)?, at).ok()?;
        if !matches!(step.flow, Flow::Next) {
            return None;
        }
        let w = word(img, at)?;
        let op = w >> 26;
        let (rs, rt, rd, f) = ((w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63);
        if op == 0 && matches!(f, 10 | 11) && rd == target {
            return None;
        }
        if step.writes & bits(target) == 0 {
            continue;
        }
        match op {
            35 | 39 if rs != 0 && w & 3 == 0 => return Some((at, rs, w as i16 as i32)),
            // Copies that preserve the low address word.
            0 if matches!(f, 0x21 | 0x25 | 0x2d) && (rs == 0 || rt == 0) => target = rs | rt,
            0 if w & 0x7ff == 0 => target = rt,
            9 | 13 | 25 if w & 65535 == 0 => target = rs,
            _ => return None,
        }
        if target == 0 {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod callback_tests {
    use super::*;
    fn slot(ops: &[u32]) -> Option<(u32, u32, i32)> {
        let img = Image {
            entry: 0x1000,
            sections: vec![(0x1000, ops.iter().flat_map(|w| w.to_le_bytes()).collect())],
            symbols: Default::default(),
        };
        let pc = img.entry + 4 * (ops.len() as u32 - 1);
        let chain = (img.entry..pc).step_by(4).rev().collect::<Vec<_>>();
        callback_slot(&img, pc, &chain)
    }
    #[test]
    fn dynamic_callback_keeps_load_site_and_signed_displacement() {
        assert_eq!(
            slot(&[0x8e04001c, 0x8e020010, 0x0040f809]),
            Some((0x1004, 16, 16))
        );
        assert_eq!(
            slot(&[0x8e04fffc, 0x0080182d, 0x2411ffff, 0x0060f809]),
            Some((0x1000, 16, -4))
        );
        assert_eq!(slot(&[0x8e020010, 0x0085100a, 0x0040f809]), None);
        assert_eq!(slot(&[0x8e020010, 0x24420004, 0x0040f809]), None);
        assert_eq!(slot(&[0x8e020010, 0x10000002, 0x0040f809]), None);
    }
}

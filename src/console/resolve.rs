//! Fixed guest destinations and speculative table entries stay separate.
//! No host function address is derived from a guest value.
use super::*;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

fn decode(img: &Image, pc: u32) -> Option<Instruction> {
    let i = Decoder::with_ip(32, img.bytes(pc)?, pc.into(), DecoderOptions::NONE).decode();
    (!i.is_invalid()).then_some(i)
}
fn gpr(r: Register) -> Option<usize> {
    (Register::EAX..=Register::EDI)
        .contains(&r)
        .then(|| r as usize - Register::EAX as usize)
}
fn value(i: &Instruction, regs: &[Option<u32>; 8]) -> Option<u32> {
    match i.op1_kind() {
        OpKind::Register => regs[gpr(i.op1_register())?],
        OpKind::Immediate32 => Some(i.immediate32()),
        OpKind::Immediate8to32 => Some(i.immediate8to32() as u32),
        _ => None,
    }
}
fn address(i: &Instruction, regs: &[Option<u32>; 8]) -> Option<u32> {
    let val = |r| {
        if r == Register::None {
            Some(0)
        } else {
            regs[gpr(r)?]
        }
    };
    Some(
        i.memory_displacement32()
            .wrapping_add(val(i.memory_base())?)
            .wrapping_add(val(i.memory_index())?.wrapping_mul(i.memory_index_scale())),
    )
}
fn x86(img: &Image, data: &Image, pc: u32, path: &[u32]) -> Option<(Option<u32>, Vec<u32>)> {
    let i = decode(img, pc)?;
    let mut regs = [None; 8];
    for &p in path.iter().rev() {
        let op = decode(img, p)?;
        if matches!(
            op.mnemonic(),
            Mnemonic::Nop | Mnemonic::Cmp | Mnemonic::Test
        ) {
            continue;
        }
        let Some(d) = gpr(op.op0_register()) else {
            regs.fill(None);
            continue;
        };
        let a = regs[d];
        let b = value(&op, &regs);
        use Mnemonic::*;
        regs[d] = match op.mnemonic() {
            Mov => b,
            Lea => address(&op, &regs),
            Add => a.zip(b).map(|(x, y)| x.wrapping_add(y)),
            Sub | Xor if op.op0_register() == op.op1_register() => Some(0),
            Sub => a.zip(b).map(|(x, y)| x.wrapping_sub(y)),
            And => a.zip(b).map(|(x, y)| x & y),
            Or => a.zip(b).map(|(x, y)| x | y),
            Xor => a.zip(b).map(|(x, y)| x ^ y),
            _ => {
                regs.fill(None);
                None
            }
        };
    }
    let valid = |&a: &u32| Target::Xbox.lift(img, a).is_ok();
    if i.op0_kind() == OpKind::Register {
        return Some((regs[gpr(i.op0_register())?].filter(valid), vec![]));
    }
    // A mutable jump table is useful for dispatch, never a proof that a
    // different target is impossible. Scan only a contiguous mapped prefix.
    let (start, n) = if let Some(a) = address(&i, &regs) {
        (a, 1)
    } else if i.memory_index_scale() == 4 && i.memory_base() == Register::None {
        (i.memory_displacement32(), 256)
    } else {
        return None;
    };
    let mut out = Vec::new();
    // An index often selects a struct, not a vector of pointers.
    // LEA r,[r+2*r]; push ...; call [base+4*r] selects 12-byte records.
    let mut stride = 1;
    if n > 1 {
        for &p in path {
            let ins = decode(img, p)?;
            if ins.mnemonic() == Mnemonic::Push && i.memory_index() != Register::ESP {
                continue;
            }
            if ins.mnemonic() == Mnemonic::Lea
                && ins.op0_register() == i.memory_index()
                && ins.memory_base() == ins.memory_index()
                && ins.memory_base() != Register::None
                && ins.memory_displacement32() == 0
            {
                stride = 1 + ins.memory_index_scale() as usize;
            }
            break;
        }
    }
    for w in data.bytes(start)?.chunks_exact(4).step_by(stride).take(n) {
        let a = u32::from_le_bytes(w.try_into().ok()?);
        if !valid(&a) {
            break;
        }
        out.push(a);
    }
    out.sort_unstable();
    out.dedup();
    Some((None, out))
}
pub(super) fn targets(
    arch: Target,
    img: &Image,
    data: &Image,
    pc: u32,
    path: &[u32],
    guarded: &[u32],
) -> (Option<u32>, Vec<u32>) {
    match arch {
        Target::Power => (
            power::resolve_path(img, pc, path),
            power::candidates(img, pc, guarded),
        ),
        Target::Ps2 => (
            ps2::resolve_path(img, pc, path),
            ps2::candidates(img, pc, path),
        ),
        Target::Xbox => x86(img, data, pc, path).unwrap_or_default(),
    }
}

/// A linker may bind an absent weak symbol to zero. Prove the guarded call
/// unreachable from the original instructions and actual predecessor edges.
pub(super) fn branch(arch: Target, img: &Image, pc: u32, path: &[u32]) -> Option<bool> {
    if arch == Target::Ps2 {
        return ps2::branch_taken(img, pc, path);
    }
    if arch != Target::Power || path.len() < 3 {
        return None;
    }
    let word = |a| Some(u32::from_be_bytes(img.bytes(a)?.get(..4)?.try_into().ok()?));
    let (hi, lo, cmp, br) = (word(path[2])?, word(path[1])?, word(path[0])?, word(pc)?);
    let reg = hi >> 21 & 31;
    if reg == 0
        || hi & 0xfc1f_0000 != 0x3c00_0000
        || lo >> 16 != (0x3800 | reg << 5 | reg)
        || cmp >> 16 != 0x2c00 | reg
    {
        return None;
    }
    let eq = (hi << 16).wrapping_add(lo as i16 as u32) == cmp as i16 as u32;
    match br >> 16 {
        0x4182 | 0x4d82 => Some(eq),
        0x4082 | 0x4c82 => Some(!eq),
        _ => None,
    }
}

/// Detect a pointer fetched from a verified kernel import. Even a perfectly
/// contiguous load sequence can have a second entry in the middle (a loop),
/// so this only enables a guarded runtime alternative. Never substitute the
/// name simply because the immediate happens to resemble a kernel ordinal.
pub(super) fn register_import(
    img: &Image,
    tables: &Image,
    code: &BTreeMap<u32, analysis::Node>,
    pc: u32,
) -> Option<((u32, u32, u32, String), String)> {
    let call = decode(img, pc)?;
    if call.mnemonic() != Mnemonic::Call || call.op0_kind() != OpKind::Register {
        return None;
    }
    let reg = call.op0_register();
    if reg == Register::ESP || gpr(reg).is_none() {
        return None;
    }
    let mut at = pc;
    for (&p, n) in code.range(..pc).rev().take(16) {
        if n.next != at || !matches!(n.step.flow, Flow::Next) {
            return None;
        }
        at = p;
        let ins = decode(img, p)?;
        if matches!(ins.mnemonic(), Mnemonic::Push | Mnemonic::Nop) {
            continue;
        }
        if ins.mnemonic() != Mnemonic::Mov
            || ins.op0_register() != reg
            || ins.op1_kind() != OpKind::Memory
            || ins.memory_base() != Register::None
            || ins.memory_index() != Register::None
            || matches!(ins.segment_prefix(), Register::FS | Register::GS)
        {
            return None;
        }
        let slot = ins.memory_displacement32();
        let token = u32::from_le_bytes(tables.bytes(slot)?.get(..4)?.try_into().ok()?);
        let mut handler = Step {
            len: call.len() as u32,
            c: String::new(),
            flow: Flow::Next,
            reads: 0,
            writes: 0,
        };
        xbox::annotate_slot(img, slot, false, &mut handler);
        let Flow::Service(name) = handler.flow else {
            return None;
        };
        let ordinal = name
            .strip_prefix("xboxkrnl!")?
            .split_once(':')?
            .0
            .parse::<u32>()
            .ok()?;
        if token != (0x80000000 | ordinal) {
            return None;
        }
        let next = code[&pc].next;
        let guard = format!(
            "if(zdst=={token}u && rd32(s,{slot}u)==zdst){{ {} s->pc={next}u;break; }}",
            handler.c
        );
        return Some(((p, slot, token, name), guard));
    }
    None
}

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

// Include explicit, implicit and conditional writes, even to AL or AH
// when tracking EAX. Any such write ends the search for an earlier load.
fn writes_alias(
    factory: &mut iced_x86::InstructionInfoFactory,
    ins: &Instruction,
    reg: Register,
) -> bool {
    use iced_x86::OpAccess;
    factory.info(ins).used_registers().iter().any(|used| {
        used.register().full_register32() == reg
            && matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
    })
}

#[cfg(test)]
#[test]
fn import_register_clobbers() {
    let mut info = iced_x86::InstructionInfoFactory::new();
    let mut writes = |bytes: &[u8], reg| {
        let ins = Decoder::new(32, bytes, DecoderOptions::NONE).decode();
        assert!(!ins.is_invalid());
        writes_alias(&mut info, &ins, reg)
    };
    assert!(writes(&[0xb4, 0xff], Register::EAX)); // mov ah, 0xff
    assert!(writes(&[0x0f, 0x44, 0xf2], Register::ESI)); // cmovz esi, edx
    assert!(writes(&[0xf7, 0xe1], Register::EDX)); // mul ecx
    assert!(!writes(&[0x89, 0x3e], Register::EDI)); // mov [esi], edi
    assert!(!writes(&[0xff, 0xd3], Register::EBX)); // call ebx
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
    // A cdecl/stdcall/fastcall callee preserves these four registers.
    let saved = matches!(
        reg,
        Register::EBX | Register::EBP | Register::ESI | Register::EDI
    );
    // Follow real intra-procedural edges. Loops can have a backward edge
    // and padding can separate two basic blocks. Do not infer fallthrough
    // from the previous address in the map.
    let mut predecessors = BTreeMap::<u32, Vec<u32>>::new();
    for (&p, n) in code.range(..pc).rev().take(256) {
        let mut add = |to| predecessors.entry(to).or_default().push(p);
        match n.step.flow {
            Flow::Next => add(n.next),
            Flow::Call(_) | Flow::IndirectCall(_) | Flow::Service(_) if saved => add(n.next),
            Flow::Branch(_, target) => {
                if n.taken != Some(false) {
                    add(target);
                }
                if n.taken != Some(true) {
                    add(n.next);
                }
            }
            Flow::Jump(target) => add(target),
            _ => {}
        }
    }
    let mut pending = std::collections::VecDeque::from([pc]);
    let mut info = iced_x86::InstructionInfoFactory::new();
    // Find a path to a reaching definition. Other entries and ABI
    // violations are handled by the live slot and token guard.
    while let Some(at) = pending.pop_front() {
        for p in predecessors.remove(&at).unwrap_or_default() {
            let Some(ins) = decode(img, p) else { continue };
            if !writes_alias(&mut info, &ins, reg) {
                pending.push_back(p);
                continue;
            }
            if let Some(alias) = import_load(img, tables, code[&pc].next, &call, &ins) {
                return Some(alias);
            }
        }
    }
    None
}

fn import_load(
    img: &Image,
    tables: &Image,
    next: u32,
    call: &Instruction,
    ins: &Instruction,
) -> Option<((u32, u32, u32, String), String)> {
    let reg = call.op0_register();
    let p = ins.ip32();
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

    let guard = format!(
        "if(zdst=={token}u && rd32(s,{slot}u)==zdst){{ {} s->pc={next}u;break; }}",
        handler.c
    );
    Some(((p, slot, token, name), guard))
}

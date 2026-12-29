//! Local evidence only: no object types are asserted from an isolated load.
use super::*;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use serde_json::{Value, json};
#[derive(Clone, Copy)]
struct Load {
    base: u32,
    dst: u32,
    offset: i32,
    width: u32,
}
fn gpr(r: Register) -> Option<u32> {
    if r.is_gpr32() {
        Some(r.number() as u32)
    } else {
        None
    }
}
fn data(arch: Target, b: &[u8]) -> Option<Load> {
    if arch == Target::Xbox {
        let mut decoder = Decoder::new(32, b, DecoderOptions::NONE);
        let i = decoder.decode();
        if !matches!(
            i.mnemonic(),
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Call
        ) || i.memory_index() != Register::None
            || i.has_segment_prefix()
        {
            return None;
        }
        let call = i.mnemonic() == Mnemonic::Call;
        if i.op_kind(u32::from(!call)) != OpKind::Memory {
            return None;
        }
        return Some(Load {
            base: gpr(i.memory_base())?,
            dst: if call { 32 } else { gpr(i.op0_register())? },
            offset: i.memory_displacement32() as i32,
            width: i.memory_size().size() as u32,
        });
    }
    let bytes = b.get(..4)?.try_into().ok()?;
    let ppc = arch == Target::Power;
    let w = if ppc {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    };
    let width = match (ppc, w >> 26) {
        (true, 32) | (false, 35 | 39) => 4,
        (true, 34) | (false, 32 | 36) => 1,
        (true, 40 | 42) | (false, 33 | 37) => 2,
        _ => return None,
    };
    let (a, d) = ((w >> 21) & 31, (w >> 16) & 31);
    let (base, dst) = if ppc { (d, a) } else { (a, d) };
    if base == 0 {
        return None;
    }
    Some(Load {
        base,
        dst,
        offset: w as i16 as i32,
        width,
    })
}
pub fn recover(layout: &Layout, img: &Image) -> Value {
    let mut fields = BTreeMap::<(u32, i32, u32), Vec<u32>>::new();
    let mut slots = vec![];
    let mut stack = BTreeMap::<i32, u32>::new();
    for (&pc, n) in &layout.code {
        let Some(a) = img.bytes(pc).and_then(|b| data(layout.arch, b)) else {
            continue;
        };
        if layout.arch == Target::Xbox && a.base == 4 {
            if a.offset >= 4 && a.offset % 4 == 0 {
                stack.entry(a.offset).or_insert(pc);
            }
            continue;
        }
        let plausible = match layout.arch {
            Target::Power => a.base == 3,
            Target::Ps2 => a.base == 4,
            Target::Xbox => a.base == 1,
        };
        if !plausible || a.offset < 0 || a.offset >= 65536 {
            continue;
        }
        fields
            .entry((a.base, a.offset, a.width))
            .or_default()
            .push(pc);
        if a.width != 4 || !matches!(n.step.flow, Flow::Next) {
            continue;
        }
        let Some(b) = img.bytes(n.next).and_then(|b| data(layout.arch, b)) else {
            continue;
        };
        if b.base != a.dst || b.offset < 0 || b.offset % 4 != 0 || b.width != 4 {
            continue;
        }
        let Some(second) = layout.code.get(&n.next) else {
            continue;
        };
        let call = match layout.arch {
            Target::Xbox if b.dst == 32 => n.next,
            Target::Power => {
                let Some(mt) = layout.code.get(&second.next) else {
                    continue;
                };
                let Some(x) = img.bytes(second.next).and_then(|x| x.get(..4)) else {
                    continue;
                };
                if x != (0x7c0903a6u32 | (b.dst << 21)).to_be_bytes() {
                    continue;
                }
                mt.next
            }
            Target::Ps2 => {
                let Some(x) = img.bytes(second.next).and_then(|x| x.get(..4)) else {
                    continue;
                };
                if x != ((b.dst << 21) | 0xf809).to_le_bytes() {
                    continue;
                }
                second.next
            }
            _ => continue,
        };
        if layout
            .code
            .get(&call)
            .is_some_and(|x| matches!(x.step.flow, Flow::IndirectCall(_)))
        {
            slots.push(
                json!({"vptr_load":pc,"object_offset":a.offset,"slot":b.offset/4,"call":call}),
            );
        }
    }
    let rows:Vec<_>=fields.into_iter().map(|((base,offset,width),sites)|json!({"base_reg":base,"byte_offset":offset,"width":width,"sites":sites})).collect();
    json!({"field_candidates":rows,"virtual_call_candidates":slots,"esp_relative_loads":stack,
 "basis":"argument-register loads and adjacent vptr/slot/call patterns; register reuse and stack frames can produce false positives"})
}

/// Track a stable entry stack position through the straight-line x86 prologue.
/// Stop when stack position ceases to be knowable, rather than guessing across
/// calls, loops, stack realignment or dynamic alloca.
pub fn stack_evidence(layout: &Layout, img: &Image) -> Value {
    if layout.arch != Target::Xbox {
        return Value::Null;
    }
    let mut esp = 0i64;
    let mut ebp = None;
    let mut pc = layout.entry;
    let mut words = BTreeMap::<i64, Vec<u32>>::new();
    let mut cleanup = BTreeMap::new();
    for (&p, node) in &layout.code {
        if matches!(node.step.flow, Flow::Return)
            && let Some(b) = img.bytes(p)
        {
            let ins = Decoder::new(32, b, DecoderOptions::NONE).decode();
            cleanup.insert(p, ins.stack_pointer_increment() - 4);
        }
    }
    for _ in 0..layout.code.len() {
        let Some(node) = layout.code.get(&pc) else {
            break;
        };
        let Some(b) = img.bytes(pc) else { break };
        let i = Decoder::new(32, b, DecoderOptions::NONE).decode();
        if let Some(l) = data(Target::Xbox, b) {
            let base = match l.base {
                4 => Some(esp),
                5 => ebp,
                _ => None,
            };
            if let Some(x) = base {
                let offset = x + i64::from(l.offset);
                if (4..=65535).contains(&offset) {
                    words.entry(offset).or_default().push(pc);
                }
            }
        }
        if !matches!(node.step.flow, Flow::Next) {
            break;
        }
        let dst = i.op0_register();
        let src = i.op1_register();
        if node.step.writes & mask(5) != 0 {
            ebp = if i.mnemonic() == Mnemonic::Mov && dst == Register::EBP && src == Register::ESP {
                Some(esp)
            } else {
                None
            };
        }
        match i.mnemonic() {
            Mnemonic::Push | Mnemonic::Pop
                if dst != Register::ESP || i.mnemonic() == Mnemonic::Push =>
            {
                esp += i64::from(i.stack_pointer_increment())
            }
            Mnemonic::Add | Mnemonic::Sub
                if dst == Register::ESP
                    && matches!(i.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32) =>
            {
                let n = i.immediate(1) as i32 as i64;
                esp += if i.mnemonic() == Mnemonic::Add { n } else { -n }
            }
            Mnemonic::Mov if dst == Register::ESP && src == Register::EBP => {
                if let Some(v) = ebp {
                    esp = v
                } else {
                    break;
                }
            }
            _ if node.step.writes & mask(4) != 0 || matches!(dst, Register::SP | Register::ESP) => {
                break;
            }
            _ => {}
        }
        pc = node.next;
    }
    json!({"entry_esp_reads":words,"ret_cleanup_bytes":cleanup,"basis":"straight-line load offsets; ret cleanup includes every reachable return"})
}

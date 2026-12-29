//! Opt-in Emotion Engine translation for native ELF32/R5900 images.
//!
//! A GPR's scalar value is its low 64 bits. A scalar write leaves its upper
//! half intact. The decoder keeps reads and unconditional writes separate so
//! the caller can detect live-in argument registers across branches and slots.
//! This does not infer argument types or prove that a register is a parameter.
use super::*;
#[path = "ps2/resolve.rs"]
mod resolve;
#[path = "ps2/vector.rs"]
mod vector;
pub use resolve::{branch_taken, callback_slot, candidates, resolve_path};
pub const HELPERS: &str = include_str!("ps2/ee.h");

/// Accept file-backed R5900 PT_LOAD segments, not generic MIPS or PS1 ELFs.
pub fn load(data: &[u8]) -> Res<Image> {
    let range = |p: usize, n: usize| {
        data.get(p..p.saturating_add(n))
            .ok_or_else(|| "truncated EE ELF".to_string())
    };
    let h = |p: usize| -> Res<usize> {
        Ok(u16::from_le_bytes(range(p, 2)?.try_into().unwrap()) as usize)
    };
    let w = |p: usize| -> Res<u32> { Ok(u32::from_le_bytes(range(p, 4)?.try_into().unwrap())) };
    if range(0, 7)? != b"\x7fELF\x01\x01\x01"
        || h(16)? != 2
        || h(18)? != 8
        || w(36)? & 0x00ff_0000 != 0x0092_0000
    {
        return Err("expected a little-endian ELF32 R5900 executable".into());
    }
    let entry = w(24)?;
    let ph = w(28)? as usize;
    let phlen = h(42)?;
    let phnum = h(44)?;
    if phlen < 32 || phnum > 4096 || entry & 3 != 0 {
        return Err("invalid EE header".into());
    }
    range(ph, phlen * phnum)?;
    let mut sections: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut cpu_entry = false;
    let mut total = 0usize;
    for i in 0..phnum {
        let p = ph + i * phlen;
        if w(p)? != 1 {
            continue;
        }
        let off = w(p + 4)? as usize;
        let base = w(p + 8)?;
        let n = w(p + 16)?;
        if n == 0 {
            continue;
        }
        let end = base.checked_add(n).ok_or("EE segment address overflow")?;
        total = total
            .checked_add(n as usize)
            .ok_or("EE file size overflow")?;
        if total > 128 << 20
            || n > w(p + 20)?
            || sections
                .iter()
                .any(|(a, b)| base < *a + b.len() as u32 && *a < end)
        {
            return Err("invalid or overlapping EE load segments".into());
        }
        if w(p + 24)? & 1 != 0 && (base..end).contains(&entry) {
            cpu_entry = true
        }
        sections.push((base, range(off, n as usize)?.to_vec()));
    }
    if !cpu_entry {
        return Err("EE entry outside executable file bytes".into());
    }
    let sh = w(32)? as usize;
    let sl = h(46)?;
    let sn = h(48)?;
    let mut symbols = BTreeMap::new();
    if sn != 0 {
        if sl < 40 {
            return Err("invalid EE section size".into());
        }
        range(sh, sl * sn)?;
        for i in 0..sn {
            let p = sh + i * sl;
            if !matches!(w(p)?, 2 | 11) {
                continue;
            }
            let stridx = w(p + 24)? as usize;
            let el = w(p + 36)? as usize;
            if stridx >= sn || el < 16 {
                return Err("invalid EE symbol table".into());
            }
            let strp = sh + stridx * sl;
            let names = range(w(strp + 16)? as usize, w(strp + 20)? as usize)?;
            let so = w(p + 16)? as usize;
            let sz = w(p + 20)? as usize;
            range(so, sz)?;
            if sz / el > 500_000 {
                return Err("excessive EE symbol count".into());
            }
            for j in 0..sz / el {
                let q = so + j * el;
                if data[q + 12] & 15 != 2 || h(q + 14)? == 0 {
                    continue;
                }
                let addr = w(q + 4)?;
                if !sections
                    .iter()
                    .any(|(a, b)| addr >= *a && addr - *a < b.len() as u32)
                {
                    continue;
                }
                if let Some(name) = names
                    .get(w(q)? as usize..)
                    .and_then(|s| s.get(..s.iter().take(1024).position(|c| *c == 0)?))
                    && !name.is_empty()
                {
                    symbols
                        .entry(addr)
                        .or_insert_with(|| String::from_utf8_lossy(name).into_owned());
                }
            }
        }
    }
    Ok(Image {
        entry,
        sections,
        symbols,
    })
}

fn reg(n: u32) -> String {
    if n == 0 {
        "UINT64_C(0)".into()
    } else {
        format!("s->r[{n}]")
    }
}
fn bits(n: u32) -> u32 {
    mask(n) & !1
}
fn emit(c: String, reads: u32, writes: u32) -> Step {
    Step {
        len: 4,
        c,
        flow: Flow::Next,
        reads,
        writes,
    }
}
// Evaluate even a discarded load, so invalid addresses still fault.
fn write(n: u32, v: String, reads: u32) -> Step {
    emit(
        if n == 0 {
            format!("(void)({v});")
        } else {
            format!("s->r[{n}] = {v};")
        },
        reads,
        bits(n),
    )
}
fn transfer(flow: Flow, reads: u32, writes: u32) -> Step {
    Step {
        flow,
        ..emit(String::new(), reads, writes)
    }
}
fn branch(cond: String, target: u32, likely: bool, reads: u32) -> Step {
    transfer(
        if likely {
            Flow::Likely(cond, target)
        } else {
            Flow::Branch(cond, target)
        },
        reads,
        0,
    )
}

// CPU semantics reference: Emotion Engine Core Instruction Set Manual,
// instructions BREAK, Txx, SYSCALL, ADD[I], SUB, DADD[I], DSUB, BC0 and MFC0.
// https://docs.alexrp.com/mips/ee_insns.pdf
// COP0 status mask, DI/EI and the 10-bit D_STAT/D_PCR branch condition:
// https://github.com/PCSX2/pcsx2/blob/master/pcsx2/COP0.cpp
// https://github.com/PCSX2/pcsx2/blob/master/pcsx2/Dmac.h
fn conditional_trap(cond: u32, x: &str, y: &str, reads: u32) -> Step {
    let test = match cond {
        0 => format!("(i64){x} >= (i64){y}"),
        1 => format!("{x} >= {y}"),
        2 => format!("(i64){x} < (i64){y}"),
        3 => format!("{x} < {y}"),
        4 => format!("{x} == {y}"),
        6 => format!("{x} != {y}"),
        _ => unreachable!(),
    };
    emit(format!("if({test}) ee_exception(s,13);"), reads, 0)
}

fn service(kind: &str, reads: u32) -> Step {
    transfer(Flow::Service(kind.to_string()), reads, 0)
}

pub fn lift(bytes: &[u8], pc: u32) -> Res<Step> {
    if pc & 3 != 0 {
        return Err("unaligned EE instruction".into());
    }
    let w = u32::from_le_bytes(
        bytes
            .get(..4)
            .ok_or("truncated EE instruction")?
            .try_into()
            .unwrap(),
    );
    let op = w >> 26;
    let (rs, rt, rd, sh, f) = (
        (w >> 21) & 31,
        (w >> 16) & 31,
        (w >> 11) & 31,
        (w >> 6) & 31,
        w & 63,
    );
    let (x, y) = (reg(rs), reg(rt));
    let (a, b) = (bits(rs), bits(rt));
    let both = a | b;
    let imm = w as i16 as i32;
    let ui = w & 65535;
    let dest = pc.wrapping_add(4).wrapping_add_signed(4 * imm);
    let addr = format!("((u32){x}+({imm}))");
    let jump = ((pc.wrapping_add(4)) & 0xf000_0000) | ((w & 0x03ff_ffff) << 2);
    let bad = || format!("unsupported EE instruction {w:#010x} at {pc:#x}");
    let ret = match op {
        0 if w == 0 => emit(String::new(), 0, 0),
        0 if f == 0x0c => service("ee.syscall", bits(3)),
        0 if f == 0x0d => Step {
            flow: Flow::Trap,
            ..emit("ee_exception(s,9);".into(), 0, 0)
        },
        0 if matches!(f, 0x30..=0x34 | 0x36) => conditional_trap(f & 7, &x, &y, both),
        0 if sh == 0 && matches!(f, 0x20 | 0x22 | 0x2c | 0x2e) => emit(
            format!(
                "ee_checked(s,{rd},{x},{y},{},{});",
                (f >= 0x2c) as u8,
                (f & 2 != 0) as u8
            ),
            both,
            bits(rd),
        ),
        1 if matches!(rt, 8..=12 | 14) => conditional_trap(rt & 7, &x, &format!("(u64)({imm})"), a),
        8 | 24 => emit(
            format!(
                "ee_checked(s,{rt},{x},(u64)({imm}),{},0);",
                (op == 24) as u8
            ),
            a,
            b,
        ),
        16 if rs == 0 && w & 2047 == 0 => match rd {
            6 => write(rt, "s->ee_wired&63u".into(), 0),
            12 => write(rt, "ee_sx(s->ee_status&0xf0c79c1fu)".into(), 0),
            // Cache-service state, including DXLTG (0x10) in PS2SDK opDCache.
            28 => write(rt, "ee_sx(s->ee_taglo)".into(), 0),
            13 => write(rt, "ee_sx(s->ee_cause)".into(), 0),
            14 => write(rt, "ee_sx(s->ee_epc)".into(), 0),
            _ => return Err(bad()),
        },
        // EE Core User's Manual pp. 64 and 68 (https://docs.alexrp.com/mips/ee.pdf).
        // Writing Wired resets Random to 47. Random reads remain unsupported:
        // this driver has no guest cycle counter. Invalid bounds are undefined.
        16 if rs == 4 && rd == 6 && w & 2047 == 0 => emit(
            format!(
                "{{u32 bound=(u32){y}&63u; if(bound>47) s->fault=3; else {{s->ee_wired=bound;s->ee_random=47;}}}}"
            ),
            b,
            0,
        ),
        16 if rs == 4 && rd == 28 && w & 2047 == 0 => emit(format!("s->ee_taglo=(u32){y};"), b, 0),
        // D_STAT and D_PCR are caller-provided device snapshots. There is no
        // synthetic DMA progress. A polling loop can exhaust its budget.
        16 if rs == 8 && rt < 4 => branch(
            format!(
                "((s->ee_d_stat | ~s->ee_d_pcr) & 1023u) {} 1023u",
                if rt & 1 != 0 { "==" } else { "!=" }
            ),
            dest,
            rt >= 2,
            0,
        ),
        16 if matches!(w, 0x42000038 | 0x42000039) => emit(
            format!(
                "if((s->ee_status & 0x20006u) || !(s->ee_status & 0x18u)) s->ee_status {};",
                if w & 1 == 0 {
                    "|= 0x10000u"
                } else {
                    "&= ~0x10000u"
                }
            ),
            0,
            0,
        ),
        // The data cache and the PS2 kernel are external to the replay CPU.
        // Dispatch services explicitly, not as always-successful operations.
        // DXLTG, DXWBIN, DXIN and DHWBIN require a caller-supplied cache
        // model. See https://github.com/ps2dev/ps2sdk/blob/master/ee/kernel/src/kernel.S
        47 if matches!(rt, 0x10 | 0x14 | 0x16 | 0x18) => service("ee.cache", a),
        0 if matches!(f, 0x18..=0x1b) && sh == 0 => product(w, false, false)?,
        0 if matches!(
            f,
            0 | 2 | 3 | 4 | 6 | 7 | 0x14 | 0x16 | 0x17 | 0x38 | 0x3a | 0x3b | 0x3c | 0x3e | 0x3f
        ) =>
        {
            let var = matches!(f, 4 | 6 | 7 | 0x14 | 0x16 | 0x17);
            if (var && sh != 0) || (!var && rs != 0) {
                return Err(bad());
            }
            let wide = f >= 0x14;
            let count = if var {
                format!("({x}&{})", if wide { 63 } else { 31 })
            } else {
                (sh + if f >= 0x3c { 32 } else { 0 }).to_string()
            };
            let kind = match (wide, f & 3) {
                (true, 3) => "i64",
                (true, _) => "u64",
                (false, 3) => "i32",
                _ => "u32",
            };
            let operator = if f & 3 == 0 { "<<" } else { ">>" };
            let v = format!("(({kind}){y}{operator}{count})");
            write(
                rd,
                if wide { v } else { format!("ee_sx({v})") },
                if var { both } else { b },
            )
        }
        0 if sh == 0 => match f {
            8 if rt == 0 && rd == 0 => transfer(
                if rs == 31 {
                    Flow::Return
                } else {
                    Flow::Indirect(x)
                },
                a,
                0,
            ),
            9 if rt == 0 && rd == 31 && rs != 31 => transfer(Flow::IndirectCall(x), a, bits(31)),
            9 if rt == 0 && rd == 0 => transfer(Flow::Indirect(x), a, 0),
            10 | 11 => emit(
                format!(
                    "if ({y} {} 0) {{ {} }}",
                    if f == 10 { "==" } else { "!=" },
                    write(rd, x, a).c
                ),
                both,
                0,
            ),
            0xf if w == 0xf => emit("/* sync on single CPU */".into(), 0, 0),
            0x10 | 0x12 if rs == 0 && rt == 0 => {
                write(rd, if f == 16 { "s->hi0" } else { "s->lo0" }.into(), 0)
            }
            0x11 | 0x13 if rt == 0 && rd == 0 => emit(
                format!("s->{}0 = {x};", if f == 17 { "hi" } else { "lo" }),
                a,
                0,
            ),
            0x21 => write(rd, format!("ee_sx((u32){x}+(u32){y})"), both),
            0x23 => write(rd, format!("ee_sx((u32){x}-(u32){y})"), both),
            0x24 => write(rd, format!("{x} & {y}"), both),
            0x25 => write(rd, format!("{x} | {y}"), both),
            0x26 => write(rd, format!("{x} ^ {y}"), both),
            0x27 => write(rd, format!("~({x} | {y})"), both),
            0x28 if rs == 0 && rt == 0 => write(rd, "s->ee_sa".into(), 0),
            0x29 if rt == 0 && rd == 0 => emit(format!("s->ee_sa = {x}&15u;"), a, 0),
            0x2a => write(rd, format!("(i64){x} < (i64){y}"), both),
            0x2b => write(rd, format!("{x} < {y}"), both),
            0x2d => write(rd, format!("{x} + {y}"), both),
            0x2f => write(rd, format!("{x} - {y}"), both),
            _ => return Err(bad()),
        },
        0 if w == 0x40f => emit("/* sync.p */".into(), 0, 0),
        1 if rt <= 3 => branch(
            format!("(i64){x} {} 0", if rt & 1 == 0 { "<" } else { ">=" }),
            dest,
            rt >= 2,
            a,
        ),
        1 if rt == 24 || rt == 25 => emit(
            format!(
                "s->ee_sa = (({x}^{ui}u)&{}u)<<{};",
                if rt == 24 { 15 } else { 7 },
                rt - 24
            ),
            a,
            0,
        ),
        2 => transfer(Flow::Jump(jump), 0, 0),
        3 => transfer(Flow::Call(jump), 0, bits(31)),
        4 | 5 | 20 | 21 => branch(
            format!("{x} {} {y}", if op & 1 == 0 { "==" } else { "!=" }),
            dest,
            op >= 20,
            both,
        ),
        6 | 7 | 22 | 23 if rt == 0 => branch(
            format!("(i64){x} {} 0", if op & 1 == 0 { "<=" } else { ">" }),
            dest,
            op >= 20,
            a,
        ),
        9 => write(rt, format!("ee_sx((u32){x}+({imm}))"), a),
        10 => write(rt, format!("(i64){x} < ({imm})"), a),
        11 => write(rt, format!("{x} < (u64)({imm})"), a),
        12..=14 => write(
            rt,
            format!("{x} {} {ui}u", ["&", "|", "^"][(op - 12) as usize]),
            a,
        ),
        15 if rs == 0 => write(rt, format!("ee_sx(0x{:08x}u)", ui << 16), 0),
        17 => cop1(w, dest)?,
        18 => vector::vu(w)?,
        25 => write(rt, format!("{x}+({imm})"), a),
        28 => vector::mmi(w)?,
        30 => emit(format!("ee_lq(s,{rt},{addr});"), a, b),
        31 => emit(format!("ee_sq(s,{rt},{addr});"), both, 0),
        32 => write(rt, format!("(i8)rd8(s,{addr})"), a),
        33 | 35 | 37 | 39 | 55 => {
            let (size, kind) = match op {
                33 => (16, "i16"),
                35 => (32, "i32"),
                37 => (16, "u16"),
                39 => (32, "u32"),
                _ => (64, "u64"),
            };
            write(
                rt,
                format!("({kind})rd{size}(s,ee_align(s,{addr},{}))", size / 8),
                a,
            )
        }
        36 => write(rt, format!("rd8(s,{addr})"), a),
        26 | 27 | 34 | 38 => {
            let n = if op < 32 { 8 } else { 4 };
            let left = (op == 26 || op == 34) as u8;
            write(rt, format!("ee_merge(s,{addr},{y},{n},{left})"), both)
        }
        42 | 44 | 45 | 46 => {
            let n = if op == 44 || op == 45 { 8 } else { 4 };
            let left = (op == 42 || op == 44) as u8;
            emit(format!("ee_split(s,{addr},{y},{n},{left});"), both, 0)
        }
        40 | 41 | 43 | 63 => {
            let n = match op {
                40 => 1,
                41 => 2,
                43 => 4,
                _ => 8,
            };
            emit(format!("ee_store(s,{addr},{y},{n});"), both, 0)
        }
        49 => emit(format!("s->ee_f[{rt}]=rd32(s,ee_align(s,{addr},4));"), a, 0),
        57 => emit(format!("ee_store(s,{addr},s->ee_f[{rt}],4);"), a, 0),
        54 | 62 => emit(
            format!("ee_vmem(s,{rt},{addr},{});", if op == 62 { 1 } else { 0 }),
            a,
            0,
        ),
        _ => return Err(bad()),
    };
    Ok(ret)
}

fn product(w: u32, second: bool, add: bool) -> Res<Step> {
    let (rs, rt, rd) = ((w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31);
    let (x, y) = (reg(rs), reg(rt));
    let k = second as u8;
    let read = bits(rs) | bits(rt);
    if !add && w & 2 != 0 {
        if rd != 0 {
            return Err("invalid EE divide destination".into());
        }
        Ok(emit(
            format!("ee_div(&s->lo{k},&s->hi{k},{x},{y},{});", w & 1),
            read,
            0,
        ))
    } else {
        Ok(emit(
            format!(
                "ee_mul(&s->lo{k},&s->hi{k},{x},{y},{},{}); {}",
                w & 1,
                add as u8,
                write(rd, format!("s->lo{k}"), 0).c
            ),
            read,
            bits(rd),
        ))
    }
}

// Successful single-precision path only. Raw transfers are bit preserving.
// Arithmetic uses host binary32, not an emulation of EE denormals or flags.
fn cop1(w: u32, dest: u32) -> Res<Step> {
    let (mode, t, d, h, f) = (
        (w >> 21) & 31,
        (w >> 16) & 31,
        (w >> 11) & 31,
        (w >> 6) & 31,
        w & 63,
    );
    let x = format!("ee_asf(s->ee_f[{d}])");
    let y = format!("ee_asf(s->ee_f[{t}])");
    let bad = || format!("unsupported COP1 {w:#x}");
    let c = match mode {
        0 if w & 2047 == 0 => return Ok(write(t, format!("ee_sx(s->ee_f[{d}])"), 0)),
        4 if w & 2047 == 0 => {
            return Ok(emit(format!("s->ee_f[{d}] = (u32){};", reg(t)), bits(t), 0));
        }
        8 if t < 4 => return Ok(branch(format!("s->ee_cc == {}u", t & 1), dest, t >= 2, 0)),
        20 if f == 0x20 && t == 0 => format!("s->ee_f[{h}]=ee_asu((float)(i32)s->ee_f[{d}]);"),
        16 => match f {
            0x05..=0x07 if t == 0 => format!(
                "s->ee_f[{h}]=s->ee_f[{d}] {};",
                ["& 0x7fffffffu", "", "^ 0x80000000u"][(f - 5) as usize]
            ),
            0x24 if t == 0 => format!("s->ee_f[{h}]=ee_trunc({x});"),
            0x30 | 0x32 | 0x34 | 0x36 if h == 0 => format!(
                "s->ee_cc={};",
                if f == 0x30 {
                    "0".into()
                } else {
                    format!(
                        "{x} {} {y}",
                        match f {
                            0x32 => "==",
                            0x34 => "<",
                            _ => "<=",
                        }
                    )
                }
            ),
            _ => {
                let v = match f {
                    0 | 0x18 => format!("{x}+{y}"),
                    1 | 0x19 => format!("{x}-{y}"),
                    2 | 0x1a => format!("{x}*{y}"),
                    3 => format!("ee_fdiv(s,{x},{y})"),
                    4 if d == 0 => format!("sqrtf(fabsf({y}))"),
                    0x16 => format!("ee_fdiv(s,{x},sqrtf(fabsf({y})))"),
                    0x1c | 0x1e => format!("s->ee_acc+ee_fmul({x},{y})"),
                    0x1d | 0x1f => format!("s->ee_acc-ee_fmul({x},{y})"),
                    0x28 => format!("fmaxf({x},{y})"),
                    0x29 => format!("fminf({x},{y})"),
                    _ => return Err(bad()),
                };
                if matches!(f, 0x18..=0x1a | 0x1e | 0x1f) {
                    if h != 0 {
                        return Err(bad());
                    }
                    format!("s->ee_acc={v};")
                } else {
                    format!("s->ee_f[{h}]=ee_asu({v});")
                }
            }
        },
        _ => return Err(bad()),
    };
    Ok(emit(c, 0, 0))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn one(w: u32) -> Step {
        lift(&w.to_le_bytes(), 0x1000).unwrap()
    }
    #[test]
    fn ee_liveins_and_likely() {
        let addu = one(0x00851021);
        assert_eq!((addu.reads, addu.writes), (bits(4) | bits(5), bits(2)));
        let movz = one(0x0085100a);
        assert_eq!((movz.reads, movz.writes), (bits(4) | bits(5), 0));
        assert!(matches!(one(0x5480fffe).flow, Flow::Likely(_, 0xffc)));
        assert_eq!(one(0x00000000).writes, 0);
        assert!(matches!(one(0x03e00008).flow, Flow::Return));
    }
    #[test]
    fn ee_vector_and_unsupported() {
        assert_eq!(one(0x704344c9).writes, bits(8));
        assert!(one(0x4bc521ac).c.contains("ee_v"));
        assert!(matches!(one(0x0000000c).flow,Flow::Service(k) if k=="ee.syscall"));
        assert!(lift(&[0; 3], 0).is_err());
        assert!(lift(&[0; 4], 1).is_err());
        assert!(load(&[0u8; 128]).is_err());
    }
    #[test]
    fn ee_exceptions_and_cop0() {
        let bp = one(0x000001cd);
        assert!(matches!(bp.flow, Flow::Trap));
        assert!(bp.c.contains("ee_exception(s,9)"));
        assert!(matches!(one(0x4101000b).flow, Flow::Branch(_, 0x1030)));
        assert!(matches!(one(0x4103000b).flow, Flow::Likely(_, 0x1030)));
        assert_eq!(one(0x40036000).writes, bits(3));
        assert!(matches!(one(0xbd180000).flow,Flow::Service(k) if k=="ee.cache"));
        assert!(one(0x00851020).c.contains("ee_checked"));
        assert!(one(0x00850034).c.contains("ee_exception(s,13)"));
        assert!(lift(&0x40034800u32.to_le_bytes(), 0).is_err()); // Count needs timing.
    }
    #[test]
    fn ee_wired_cache_and_vu_status() {
        let reset = one(0x40803000);
        assert_eq!((reset.reads, reset.writes), (0, 0));
        assert!(reset.c.contains("ee_random=47"));
        let tag = one(0x4002e000);
        assert!(tag.c.contains("ee_sx(s->ee_taglo)"));
        assert_eq!(tag.writes, bits(2));
        for op in [0x10, 0x14, 0x16, 0x18] {
            assert!(matches!(one(0xbcc00000|(op<<16)).flow,Flow::Service(k) if k=="ee.cache"));
        }
        let clear = one(0x48c08000);
        assert_eq!((clear.reads, clear.writes), (0, 0));
        assert!(clear.c.contains("ee_vu_status&63u"));
        assert_eq!(one(0x48c58000).reads, bits(5));
        // No implicit flag tracking or guessed Random state.
        for (w, r) in [(0x48488000, 8), (0x48448000, 4), (0x48408000, 0)] {
            let read = one(w);
            assert_eq!(read.writes, bits(r));
            assert!(matches!(read.flow,Flow::Service(k) if k=="ee.vu_status"));
            assert!(read.c.contains("ee_read_vu_status"));
        }
        assert!(lift(&0x48458001u32.to_le_bytes(), 0).is_err()); // Interlocked transfer.
        assert!(lift(&0x40020800u32.to_le_bytes(), 0).is_err());
    }
    #[test]
    fn ee_rejects_foreign_and_out_of_bounds_images() {
        let mut data = vec![0u8; 88];
        data[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        for (p, x) in [(16, 2u16), (18, 8), (42, 32), (44, 1)] {
            data[p..p + 2].copy_from_slice(&x.to_le_bytes());
        }
        for (p, x) in [
            (24, 0x1000u32),
            (28, 52),
            (36, 0x20924001),
            (52, 1),
            (56, 84),
            (60, 0x1000),
            (68, 4),
            (72, 4),
            (76, 5),
        ] {
            data[p..p + 4].copy_from_slice(&x.to_le_bytes());
        }
        assert_eq!(load(&data).unwrap().bytes(0x1000).unwrap(), &[0u8; 4]);
        for n in 0..data.len() {
            assert!(load(&data[..n]).is_err())
        }
        for (offset, value) in [
            (36, 0x20000001u32),
            (24, 0x1004),
            (76, 4),
            (72, 1),
            (56, u32::MAX),
        ] {
            let mut bad = data.clone();
            bad[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(load(&bad).is_err());
        }
    }
    #[test]
    fn ee_no_microprogram_and_no_reserved_transfer() {
        assert!(lift(&0x4a000038u32.to_le_bytes(), 0).is_err());
        assert!(lift(&0x48223802u32.to_le_bytes(), 0).is_err());
        assert!(lift(&0x03e00808u32.to_le_bytes(), 0).is_err());
        let qmfc = one(0x48223800);
        assert_eq!((qmfc.reads, qmfc.writes), (0, bits(2)));
        let qmtc = one(0x48a23800);
        assert_eq!((qmtc.reads, qmtc.writes), (bits(2), 0));
    }
}

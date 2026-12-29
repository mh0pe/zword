//! Big-endian PowerPC for GameCube and Wii. Memory is byte addressed.
//! REL modules use a caller-supplied load base. Module zero references
//! are absolute; external REL imports are rejected rather than guessed.
//! See https://wiki.axiodl.com/index.php/REL_(File_Format) and IBM 750CL
//! User's Manual, paired-single instructions and quantization registers.
use super::*;

fn word(bytes: &[u8], pos: usize) -> Result<u32, String> {
    let x = bytes
        .get(pos..)
        .and_then(|b| b.get(..4))
        .ok_or("truncated console header or table")?;
    Ok(u32::from_be_bytes(x.try_into().unwrap()))
}
fn span(bytes: &[u8], start: usize, len: usize) -> Result<&[u8], String> {
    bytes
        .get(start..)
        .and_then(|b| b.get(..len))
        .ok_or_else(|| "truncated section or table".into())
}

fn relocate(dst: &mut [u8], site: u32, kind: u8, target: u32) -> Result<(), String> {
    let bits = match kind {
        1 => target,
        3..=6 => {
            if site & 1 != 0 {
                return Err("unaligned halfword relocation".into());
            }
            let v = match kind {
                5 => target >> 16,
                6 => target.wrapping_add(0x8000) >> 16,
                _ => target,
            } as u16;
            dst.get_mut(..2)
                .ok_or("REL site out of bounds")?
                .copy_from_slice(&v.to_be_bytes());
            return Ok(());
        }
        2 | 7..=13 => {
            let branch = word(dst, 0)?;
            let wide = matches!(kind, 2 | 10);
            let mask = if wide { 0x03fffffc } else { 0x0000fffc };
            let delta = if kind >= 10 {
                target.wrapping_sub(site)
            } else {
                target
            };
            let limit = if wide { 1 << 25 } else { 1 << 15 };
            if delta & 3 != 0 || !(-limit..limit).contains(&(delta as i32)) {
                return Err("REL branch out of range or unaligned".into());
            }
            if branch >> 26 != if wide { 18 } else { 16 } || (branch & 2 == 0) != (kind >= 10) {
                return Err("REL branch instruction/relocation mismatch".into());
            }
            let mut patched = (branch & !mask) | (delta & mask);
            if matches!(kind, 8 | 9 | 12 | 13) {
                let likely = matches!(kind, 8 | 12) ^ ((delta as i32) < 0);
                patched = (patched & !(1 << 21)) | (u32::from(likely) << 21)
            }
            patched
        }
        _ => return Err(format!("unsupported REL relocation type {kind}")),
    };
    if site & 3 != 0 {
        return Err("unaligned word relocation".into());
    }
    dst.get_mut(..4)
        .ok_or("REL site out of bounds")?
        .copy_from_slice(&bits.to_be_bytes());
    Ok(())
}

const MAX_MEM: usize = 96 * 1024 * 1024;
pub const DEFAULT_REL_BASE: u32 = 0x8100_0000;

fn checked_end(start: u32, n: usize) -> Res<u32> {
    if n > MAX_MEM {
        return Err("console section too large".into());
    }
    start
        .checked_add(n as u32)
        .ok_or("console address wraps".into())
}
fn add(image: &mut Image, addr: u32, n: usize, src: Option<&[u8]>) -> Res<usize> {
    let end = checked_end(addr, n)?;
    let mut total = n;
    for (p, b) in &image.sections {
        if *p < end && addr < *p + b.len() as u32 {
            return Err("overlapping console sections".into());
        }
        total += b.len();
    }
    if total > MAX_MEM {
        return Err("console image too large".into());
    }
    let idx = image.sections.len();
    image
        .sections
        .push((addr, src.map_or_else(|| vec![0; n], |b| b.to_vec())));
    Ok(idx)
}

pub fn load(data: &[u8]) -> Res<Image> {
    // An active DOL text section cannot begin below its 0x100-byte header.
    if (1..=3).contains(&word(data, 0x1c)?)
        && word(data, 0)? != 0
        && word(data, 4)? == 0
        && word(data, 8)? == 0
    {
        rel(data, DEFAULT_REL_BASE)
    } else {
        dol(data)
    }
}

pub fn dol(data: &[u8]) -> Res<Image> {
    span(data, 0, 0x100)?;
    let entry = word(data, 0xe0)?;
    let mut image = Image {
        entry,
        sections: vec![],
        symbols: Default::default(),
    };
    let mut found = false;
    let mut ranges = Vec::new();
    for idx in 0..18 {
        let n = word(data, 0x90 + 4 * idx)? as usize;
        if n == 0 {
            continue;
        }
        let p = word(data, 4 * idx)? as usize;
        let va = word(data, 0x48 + 4 * idx)?;
        if p < 0x100 || (idx < 7 && (!va.is_multiple_of(4) || !n.is_multiple_of(4))) {
            return Err("bad DOL section offset or code alignment".into());
        }
        let bytes = span(data, p, n)?;
        if ranges.iter().any(|&(a, b)| a < p + n && p < b) {
            return Err("overlapping DOL file ranges".into());
        }
        ranges.push((p, p + n));
        add(&mut image, va, n, Some(bytes))?;
        if idx < 7 && entry >= va && entry < va + n as u32 {
            found = true
        }
    }
    if !found || !entry.is_multiple_of(4) {
        return Err("DOL entry outside aligned code".into());
    }
    // A single DOL BSS range may cover initialized small data. Clear its gaps only.
    let mut start = word(data, 0xd8)?;
    let end = checked_end(start, word(data, 0xdc)? as usize)?;
    image.sections.sort_by_key(|s| s.0);
    for i in 0..image.sections.len() {
        let (a, bytes) = &image.sections[i];
        let (a, b) = (*a, *a + bytes.len() as u32);
        if start >= end {
            break;
        }
        if a > start {
            add(&mut image, start, (a.min(end) - start) as usize, None)?;
        }
        start = start.max(b);
    }
    if start < end {
        add(&mut image, start, (end - start) as usize, None)?;
    }
    image.symbols.insert(entry, "_start".into());
    Ok(image)
}

pub fn rel(data: &[u8], base: u32) -> Res<Image> {
    let id = word(data, 0)?;
    let version = word(data, 0x1c)?;
    let header = match version {
        1 => 64,
        2 => 72,
        3 => 76,
        _ => return Err("unsupported REL version".into()),
    };
    span(data, 0, header)?;
    let count = word(data, 12)? as usize;
    let table = word(data, 16)? as usize;
    if id == 0 || !(2..=256).contains(&count) || table < header || !table.is_multiple_of(4) {
        return Err("bad REL section table".into());
    }
    span(data, table, count * 8)?;
    let align = if version == 1 {
        4
    } else {
        word(data, 64)?.max(4)
    };
    let b_align = if version == 1 {
        4
    } else {
        word(data, 68)?.max(4)
    };
    if !align.is_power_of_two() || !b_align.is_power_of_two() || !base.is_multiple_of(align) {
        return Err("bad REL alignment".into());
    }
    let end = checked_end(base, data.len())?;
    let bss = end.checked_add(b_align - 1).ok_or("REL BSS wraps")? & !(b_align - 1);
    let mut image = Image {
        entry: 0,
        sections: vec![],
        symbols: Default::default(),
    };
    let mut indices = vec![None; count];
    let mut code = vec![false; count];
    let mut first = None;
    let mut bss_bytes = 0;
    for i in 0..count {
        let field = word(data, table + 8 * i)?;
        let off = field & !1;
        let size = word(data, table + 8 * i + 4)?;
        if size == 0 {
            continue;
        }
        if i == 0 {
            return Err("REL section zero is reserved".into());
        }
        code[i] = field & 1 != 0;
        let idx = if off == 0 {
            if code[i] || bss_bytes != 0 {
                return Err("invalid REL BSS".into());
            }
            bss_bytes = size;
            add(&mut image, bss, size as usize, None)?
        } else {
            if (off as usize) < table + 8 * count {
                return Err("REL section overlaps header".into());
            }
            let bytes = span(data, off as usize, size as usize)?;
            if code[i] {
                if (off | size) & 3 != 0 {
                    return Err("unaligned REL code".into());
                }
                first.get_or_insert(base + off);
            }
            add(&mut image, base + off, size as usize, Some(bytes))?
        };
        indices[i] = Some(idx);
    }
    if bss_bytes != word(data, 32)? {
        return Err("REL BSS size mismatch".into());
    }
    image.entry = first.ok_or("no REL code")?;
    let index = |n: u8| {
        indices
            .get(n as usize)
            .copied()
            .flatten()
            .ok_or("missing REL section")
    };
    for (i, name) in ["_prolog", "_epilog", "_unresolved"].iter().enumerate() {
        let s = data[48 + i];
        if s == 0 {
            continue;
        }
        let (a, bytes) = &image.sections[index(s)?];
        let off = word(data, 52 + 4 * i)?;
        if !code[s as usize] || !off.is_multiple_of(4) || off as usize >= bytes.len() {
            return Err("invalid REL entry".into());
        }
        if i == 0 {
            image.entry = *a + off
        }
        image.symbols.insert(*a + off, name.to_string());
    }
    let imports = word(data, 40)? as usize;
    let bytes = word(data, 44)? as usize;
    let reloc = word(data, 36)? as usize;
    if !bytes.is_multiple_of(8)
        || bytes > 256 * 8
        || (bytes != 0 && (imports < table + 8 * count || reloc < imports + bytes))
    {
        return Err("invalid REL import table".into());
    }
    span(data, imports, bytes)?;
    let mut budget = data.len() / 8;
    for imp in (imports..imports + bytes).step_by(8) {
        let src = word(data, imp)?;
        let mut stream = word(data, imp + 4)? as usize;
        if stream < reloc {
            return Err("invalid REL stream".into());
        }
        let mut section: Option<usize> = None;
        let mut offset: usize = 0;
        loop {
            budget = budget.checked_sub(1).ok_or("excessive REL records")?;
            let row = span(data, stream, 8)?;
            stream += 8;
            let kind = row[2];
            let s = row[3];
            match kind {
                203 => break,
                202 => {
                    section = Some(index(s)?);
                    offset = 0;
                    continue;
                }
                _ => {}
            }
            let idx = section.ok_or("REL missing section selector")?;
            offset = offset
                .checked_add(u16::from_be_bytes([row[0], row[1]]) as usize)
                .ok_or("REL offset wraps")?;
            if offset > image.sections[idx].1.len() {
                return Err("REL site outside section".into());
            }
            if kind == 0 || kind == 201 {
                continue;
            }
            let addend = word(row, 4)?;
            let target = if src == 0 {
                addend
            } else if src == id {
                image.sections[index(s)?]
                    .0
                    .checked_add(addend)
                    .ok_or("REL target wraps")?
            } else {
                return Err(format!("unresolved external REL import module {src}"));
            };
            let (base, buf) = &mut image.sections[idx];
            relocate(&mut buf[offset..], *base + offset as u32, kind, target)?;
        }
    }
    Ok(image)
}

// Paired loads/stores use distinct halves of GQRn. Type 0 ignores scale.
// Only normal host IEEE arithmetic is modeled; no FPSCR exception flags,
// denormal flushing, reciprocal estimates or non-default rounding modes.
pub const HELPERS: &str = r#"
#include <math.h>
#include <string.h>
static inline void ppc_cr(CPU *s, unsigned n, unsigned cond) {
    unsigned sh=28-4*n;
    s->cr = (s->cr & ~(15u<<sh)) | (cond<<sh);
}
static inline void ppc_cmp(CPU *s, unsigned n, i64 a, i64 b) {
    ppc_cr(s,n,(a<b ? 8u : a>b ? 4u : 2u) | (s->xer>>31));
}
static inline u32 ppc_carry(CPU *s, u64 v) {
    s->xer = (s->xer & ~(1u<<29)) | ((u32)(v>>32)<<29);
    return (u32)v;
}
static inline u32 ppc_rot(u32 v, u32 r) {
    return (v<<(r&31)) | (v>>((0u-r)&31));
}
static inline u32 ppc_sraw(CPU *s, u32 v, u32 r) {
    r &= 63;
    u32 lost = r>=32 ? v : v & ((1u<<r)-1);
    s->xer = (s->xer & ~(1u<<29)) | ((u32)((v>>31) && lost)<<29);
    if (r>=32) return 0u-(v>>31);
    return (v>>r) | ((v>>31) ? ~(~0u>>r) : 0u);
}
static inline double ppc_ld(CPU *s, u32 a) {
    u64 bits = ((u64)rd32(s,a)<<32) | rd32(s,a+4);
    double d; memcpy(&d,&bits,8); return d;
}
static inline void ppc_sd(CPU *s, u32 a, double d) {
    u64 bits; memcpy(&bits,&d,8);
    wr32(s,a,(u32)(bits>>32)); wr32(s,a+4,(u32)bits);
}
static inline int pq_scale(u32 qr) {
    return (int)((qr >> 8) & 31) - (int)((qr >> 8) & 32);
}
static inline double pq_read(CPU *s, u32 a, u32 qr) {
    unsigned type = qr & 7;
    if (!type) {
        u32 b=rd32(s,a); float x;
        memcpy(&x,&b,4);
        return (double)x;
    }
    u32 n = (type & 1) ? rd16(s,a) : rd8(s,a);
    u32 top = (type & 1) ? 32768u : 128u;
    int v = (int)n;
    if ((type & 2) && (n & top)) v -= (int)(2u*top);
    return ldexp((double)v, -pq_scale(qr));
}
static inline void pq_write(CPU *s, u32 a, u32 qr, double x) {
    unsigned type = qr & 7;
    if (!type) {
        float f=(float)x; u32 bits;
        memcpy(&bits,&f,4); wr32(s,a,bits); return;
    }
    int limit = (type & 1) ? 65536 : 256;
    int lo = (type & 2) ? -(limit / 2) : 0;
    int hi=lo+limit-1;
    double v = ldexp(x,pq_scale(qr));
    if (isnan(v)) { s->fault = 1; return; }
    u32 bits = (u32)(int)(v<lo ? lo : v>hi ? hi : v);
    if (type&1) wr16(s,a,bits); else wr8(s,a,bits);
}
static inline void pq_transfer(CPU *s, u32 addr, u32 reg, u32 idx, int single, int store) {
    u32 qr = s->gqr[idx] >> (store ? 0 : 16);
    u32 t = qr & 7;
    if (t && t < 4) { s->fault = 1; return; }
    u32 delta = !t ? 4u : 1u + (t&1);
    if (store) {
        pq_write(s,addr,qr,s->f[reg][0]);
        if (!single) pq_write(s,addr+delta,qr,s->f[reg][1]);
    } else {
        s->f[reg][0]=pq_read(s,addr,qr);
        s->f[reg][1]=single ? 1.0 : pq_read(s,addr+delta,qr);
    }
}
"#;

fn fp(w: u32) -> Res<String> {
    if w & 1 != 0 {
        return Err("record-form FP needs FPSCR".into());
    }
    let op = w >> 26;
    let pair = op == 4;
    let d = (w >> 21) & 31;
    let a = (w >> 16) & 31;
    let b = (w >> 11) & 31;
    let c = (w >> 6) & 31;
    let x = (w >> 1) & 1023;
    let err = || format!("unsupported PPC floating operation {w:#010x}");
    if (op == 63 && matches!(x, 0 | 32)) || (pair && matches!(x, 0 | 32 | 64 | 96)) {
        let lane = x >> 6;
        if d & 3 != 0 {
            return Err(err());
        }
        return Ok(format!(
            "double ax=s->f[{a}][{lane}],bx=s->f[{b}][{lane}]; ppc_cr(s,{},ax<bx?8:ax>bx?4:ax==bx?2:1);",
            d >> 2
        ));
    }
    if op == 63 && matches!(x, 14 | 15) {
        // fctiw/fctiwz write an integer payload, consumed by stfiwx/stfd.
        let fun = if x == 15 { "trunc" } else { "nearbyint" };
        return Ok(format!(
            "double x={fun}(s->f[{b}][0]); i32 v=isnan(x)||x< -2147483648.0?(-2147483647-1):x>2147483647.0?2147483647:(i32)x; u64 bits=0xfff8000000000000ULL | (u32)v; memcpy(&s->f[{d}][0],&bits,8);"
        ));
    }
    let mut result = String::new();
    for lane in 0..(if pair { 2 } else { 1 }) {
        let av = format!("s->f[{a}][{lane}]");
        let bv = format!("s->f[{b}][{lane}]");
        let cv = format!("s->f[{c}][{lane}]");
        let expr = match x {
            12 if op == 63 => bv, // frsp
            40 if op != 59 => format!("-{bv}"),
            72 if op != 59 => bv,
            136 if op != 59 => format!("-fabs({bv})"),
            264 if op != 59 => format!("fabs({bv})"),
            528 | 560 | 592 | 624 if pair => {
                let source = if lane == 0 { a } else { b };
                let slot = (x >> (6 - lane)) & 1;
                format!("s->f[{source}][{slot}]")
            }
            _ => match x & 31 {
                10 if pair => {
                    if lane == 0 {
                        format!("s->f[{a}][0]+s->f[{b}][1]")
                    } else {
                        cv
                    }
                }
                11 if pair => {
                    if lane == 1 {
                        format!("s->f[{a}][0]+s->f[{b}][1]")
                    } else {
                        cv
                    }
                }
                12 | 13 if pair => format!("{av}*s->f[{c}][{}]", x & 1),
                14 | 15 if pair => format!("fma({av},s->f[{c}][{}],{bv})", x & 1),
                18 if c == 0 => format!("{av}/{bv}"),
                20 if c == 0 => format!("{av}-{bv}"),
                21 if c == 0 => format!("{av}+{bv}"),
                23 if op != 59 => format!("{av}>=0.0?{cv}:{bv}"),
                25 if b == 0 => format!("{av}*{cv}"),
                28 => format!("fma({av},{cv},-{bv})"),
                29 => format!("fma({av},{cv},{bv})"),
                30 => format!("-fma({av},{cv},-{bv})"),
                31 => format!("-fma({av},{cv},{bv})"),
                _ => return Err(err()),
            },
        };
        let cast = if op != 63 || x == 12 { "(float)" } else { "" };
        result.push_str(&format!("double p{lane}={cast}({expr}); "));
    }
    // Evaluate both lanes before writing either in case source == destination.
    result.push_str(&format!("s->f[{d}][0]=p0;"));
    if pair {
        result.push_str(&format!(" s->f[{d}][1]=p1;"))
    } else if op == 59 || x == 12 {
        result.push_str(&format!(" s->f[{d}][1]=p0;"))
    }
    Ok(result)
}

fn memory(w: u32) -> Option<Res<Step>> {
    let op = w >> 26;
    let d = (w >> 21) & 31;
    let a = (w >> 16) & 31;
    let b = (w >> 11) & 31;
    let x = (w >> 1) & 1023;
    let indexed = op == 31 || op == 4;
    let kind = match op {
        31 if w & 1 == 0 => match x {
            23 | 55 => 32 + (x >> 5),
            87 | 119 => 34 + ((x >> 5) & 1),
            151 | 183 => 36 + ((x >> 5) & 1),
            215 | 247 => 38 + ((x >> 5) & 1),
            279 | 311 => 40 + ((x >> 5) & 1),
            343 | 375 => 42 + ((x >> 5) & 1),
            407 | 439 => 44 + ((x >> 5) & 1),
            535 | 567 => 48 + ((x >> 5) & 1),
            599 | 631 => 50 + ((x >> 5) & 1),
            663 | 695 => 52 + ((x >> 5) & 1),
            727 | 759 => 54 + ((x >> 5) & 1),
            983 => 62,
            _ => return None,
        },
        4 if w & 1 == 0 => match x & 63 {
            6 => 56,
            38 => 57,
            7 => 60,
            39 => 61,
            _ => return None,
        },
        32..=57 | 60 | 61 => op,
        _ => return None,
    };
    let q = matches!(kind, 56 | 57 | 60 | 61);
    let update = kind & 1 != 0 && kind != 47;
    let load = matches!(kind,32..=35|40..=43|46|48..=51|56|57);
    if update && (a == 0 || (load && kind < 48 && d == a)) {
        return Some(Err("invalid update form".into()));
    }
    let base = if a == 0 {
        "0u".to_owned()
    } else {
        format!("s->r[{a}]")
    };
    let off = if indexed {
        format!("s->r[{b}]")
    } else if q {
        format!("{}u", ((w << 20) as i32 >> 20) as u32)
    } else {
        format!("{}u", w as i16 as u32)
    };
    let mut reads = if a == 0 { 0 } else { mask(a) };
    if indexed {
        reads |= mask(b)
    }
    let mut writes = if update { mask(a) } else { 0 };
    if kind < 48 {
        let span = if kind >= 46 { u32::MAX << d } else { mask(d) };
        if load { writes |= span } else { reads |= span }
    }
    let mut c = format!("u32 ea={base}+{off}; ");
    c.push_str(&match kind {
        32 | 33 => format!("s->r[{d}]=rd32(s,ea);"),
        34 | 35 => format!("s->r[{d}]=rd8(s,ea);"),
        36 | 37 => format!("wr32(s,ea,s->r[{d}]);"),
        38 | 39 => format!("wr8(s,ea,(u8)s->r[{d}]);"),
        40 | 41 => format!("s->r[{d}]=rd16(s,ea);"),
        42 | 43 => format!("s->r[{d}]=(u32)(i16)rd16(s,ea);"),
        44 | 45 => format!("wr16(s,ea,(u16)s->r[{d}]);"),
        46 => format!("for(unsigned i={d};i<32;i++,ea+=4)s->r[i]=rd32(s,ea);"),
        47 => format!("for(unsigned i={d};i<32;i++,ea+=4)wr32(s,ea,s->r[i]);"),
        48 | 49 => format!("s->f[{d}][0]=s->f[{d}][1]=pq_read(s,ea,0);"),
        50 | 51 => format!("s->f[{d}][0]=ppc_ld(s,ea);"),
        52 | 53 => format!("pq_write(s,ea,0,s->f[{d}][0]);"),
        54 | 55 => format!("ppc_sd(s,ea,s->f[{d}][0]);"),
        62 => format!("u64 bits; memcpy(&bits,&s->f[{d}][0],8); wr32(s,ea,(u32)bits);"),
        _ => {
            let fields = if indexed { w >> 7 } else { w >> 12 };
            format!(
                "pq_transfer(s,ea,{d},{},{},{});",
                fields & 7,
                (fields >> 3) & 1,
                u8::from(!load)
            )
        }
    });
    if update {
        c.push_str(&format!(" if(!s->fault)s->r[{a}]=ea;"))
    }
    Some(Ok(Step {
        len: 4,
        c,
        flow: Flow::Next,
        reads,
        writes,
    }))
}

fn branch_target(pc: u32, w: u32) -> u32 {
    let displacement = if w >> 26 == 18 {
        ((w << 6) as i32 >> 6) as u32
    } else {
        w as i16 as u32
    };
    (if w & 2 == 0 { pc } else { 0 }).wrapping_add(displacement & !3)
}

pub fn lift(bytes: &[u8], pc: u32) -> Res<Step> {
    let w = word(bytes, 0)?;
    if pc & 3 != 0 {
        return Err("misaligned PowerPC address".into());
    }
    if let Some(res) = memory(w) {
        return res;
    }
    let op = w >> 26;
    let d = (w >> 21) & 31;
    let a = (w >> 16) & 31;
    let b = (w >> 11) & 31;
    let x = (w >> 1) & 1023;
    let ui = w & 65535;
    let si = w as i16 as u32;
    let rd = format!("s->r[{d}]");
    let ra = format!("s->r[{a}]");
    let rb = format!("s->r[{b}]");
    let (mut reads, mut writes) = (0, 0);
    let mut flow = Flow::Next;
    let mut c = String::new();
    let bad = || format!("unmodeled PowerPC instruction {w:#010x} at {pc:#010x}");
    // Explicit register reads/writes are also used for parameter analysis.
    macro_rules! assign {
        ($dst:expr,$in:expr,$expr:expr,$record:expr) => {{
            let t = $dst;
            reads |= $in;
            writes |= mask(t);
            c.push_str(&format!("s->r[{t}]={};", $expr));
            if $record {
                c.push_str(&format!(" ppc_cmp(s,0,(i32)s->r[{t}],0);"))
            }
        }};
    }
    match op {
        4 | 59 | 63 => c = fp(w)?,
        7 => assign!(d, mask(a), format!("{ra}*{si}u"), false),
        8 => assign!(
            d,
            mask(a),
            format!("ppc_carry(s,(u64)~{ra}+{si}u+1u)"),
            false
        ),
        10 | 11 if d & 3 == 0 => {
            reads = mask(a);
            c = if op == 10 {
                format!("ppc_cmp(s,{}, {ra},{ui}u);", d >> 2)
            } else {
                format!("ppc_cmp(s,{}, (i32){ra},(i32){si}u);", d >> 2)
            };
        }
        12 | 13 => assign!(
            d,
            mask(a),
            format!("ppc_carry(s,(u64){ra}+{si}u)"),
            op == 13
        ),
        14 | 15 => {
            let imm = if op == 15 { ui << 16 } else { si };
            if a == 0 {
                assign!(d, 0, format!("{imm}u"), false)
            } else {
                assign!(d, mask(a), format!("{ra}+{imm}u"), false)
            }
        }
        18 => {
            let addr = branch_target(pc, w);
            flow = if w & 1 == 0 {
                Flow::Jump(addr)
            } else if addr == pc.wrapping_add(4) {
                c = format!("s->lr={addr}u;");
                Flow::Next
            } else {
                Flow::Call(addr)
            }
        }
        16 | 19 if op == 16 || matches!(x, 16 | 528) => {
            let link = w & 1 != 0;
            let count = d & 4 == 0;
            if op == 19 && x == 528 && count {
                return Err(bad());
            }
            let mut conditions = vec![];
            if count {
                c.push_str("s->ctr--; ");
                conditions.push(format!("s->ctr{}0u", if d & 2 == 0 { "!=" } else { "==" }));
            }
            if d & 16 == 0 {
                conditions.push(format!("((s->cr>>{})&1u)=={}u", 31 - a, (d >> 3) & 1))
            }
            let cond = conditions.join(" && ");
            if !cond.is_empty() && link {
                return Err(bad());
            }
            flow = if op == 16 {
                let addr = branch_target(pc, w);
                if !cond.is_empty() {
                    Flow::Branch(cond, addr)
                } else if link {
                    Flow::Call(addr)
                } else {
                    Flow::Jump(addr)
                }
            } else if link {
                Flow::IndirectCall(if x == 16 { "s->lr&~3u" } else { "s->ctr&~3u" }.into())
            } else if x == 16 {
                if cond.is_empty() {
                    Flow::Return
                } else {
                    Flow::CondReturn(cond)
                }
            } else if cond.is_empty() {
                Flow::Indirect("s->ctr&~3u".into())
            } else {
                return Err(bad());
            };
        }
        19 => {
            let lhs = format!("((s->cr>>{})&1u)", 31 - a);
            let rhs = format!("((s->cr>>{})&1u)", 31 - b);
            let expr = match x {
                33 => format!("!({lhs}|{rhs})"),
                129 => format!("{lhs}&!{rhs}"),
                193 => format!("{lhs}^{rhs}"),
                225 => format!("!({lhs}&{rhs})"),
                257 => format!("{lhs}&{rhs}"),
                289 => format!("!({lhs}^{rhs})"),
                417 => format!("{lhs}|!{rhs}"),
                449 => format!("{lhs}|{rhs}"),
                _ => return Err(bad()),
            };
            let bit = 31 - d;
            c = format!("s->cr=(s->cr&~(1u<<{bit}))|((u32)({expr})<<{bit});");
        }
        20 | 21 | 23 => {
            let mb = w >> 6 & 31;
            let me = (w >> 1) & 31;
            let lo = u32::MAX >> mb;
            let hi = u32::MAX << (31 - me);
            let bits = if mb <= me { lo & hi } else { lo | hi };
            let shift = if op == 23 {
                reads |= mask(b);
                rb
            } else {
                b.to_string()
            };
            let v = format!("(ppc_rot({rd},{shift})&{bits}u)");
            if op == 20 {
                assign!(
                    a,
                    mask(a) | mask(d),
                    format!("({ra}&~{bits}u)|{v}"),
                    w & 1 != 0
                )
            } else {
                assign!(a, mask(d), v, w & 1 != 0)
            }
        }
        24..=29 => {
            let operator = match op {
                24 | 25 => "|",
                26 | 27 => "^",
                _ => "&",
            };
            let val = if op & 1 == 1 { ui << 16 } else { ui };
            assign!(a, mask(d), format!("{rd}{operator}{val}u"), op >= 28)
        }
        31 => {
            let rc = w & 1 != 0;
            let ab = mask(a) | mask(b);
            let db = mask(d) | mask(b);
            let carry = "((s->xer>>29)&1u)";
            match x {
                0 | 32 if d & 3 == 0 => {
                    reads = ab;
                    let cast = if x == 0 { "(i32)" } else { "" };
                    c = format!("ppc_cmp(s,{}, {cast}{ra},{cast}{rb});", d >> 2)
                }
                8 => assign!(d, ab, format!("ppc_carry(s,(u64)~{ra}+{rb}+1u)"), rc),
                10 => assign!(d, ab, format!("ppc_carry(s,(u64){ra}+{rb})"), rc),
                11 => assign!(d, ab, format!("(u32)(((u64){ra}*{rb})>>32)"), rc),
                19 => assign!(d, 0, "s->cr", false),
                24 => assign!(a, db, format!("({rb}&32u)?0u:{rd}<<({rb}&31u)"), rc),
                26 => assign!(a, mask(d), format!("{rd}?(u32)__builtin_clz({rd}):32u"), rc),
                28 => assign!(a, db, format!("{rd}&{rb}"), rc),
                40 => assign!(d, ab, format!("{rb}-{ra}"), rc),
                60 => assign!(a, db, format!("{rd}&~{rb}"), rc),
                75 => assign!(
                    d,
                    ab,
                    format!("(u32)((u64)((i64)(i32){ra}*(i32){rb})>>32)"),
                    rc
                ),
                104 => assign!(d, mask(a), format!("0u-{ra}"), rc),
                124 => assign!(a, db, format!("~({rd}|{rb})"), rc),
                136 => assign!(d, ab, format!("ppc_carry(s,(u64)~{ra}+{rb}+{carry})"), rc),
                138 => assign!(d, ab, format!("ppc_carry(s,(u64){ra}+{rb}+{carry})"), rc),
                144 => {
                    let mut bits = 0u32;
                    for i in 0..8 {
                        if (w >> (12 + i)) & 1 != 0 {
                            bits |= 15 << (4 * i)
                        }
                    }
                    c = format!("s->cr=(s->cr&~{bits}u)|({rd}&{bits}u);");
                    reads = mask(d)
                }
                200 | 202 | 232 | 234 => {
                    let inv = if x & 2 == 0 { "~" } else { "" };
                    let term = if x & 32 != 0 { "0xffffffffu" } else { "0u" };
                    assign!(
                        d,
                        mask(a),
                        format!("ppc_carry(s,(u64){inv}{ra}+{term}+{carry})"),
                        rc
                    )
                }
                235 => assign!(d, ab, format!("{ra}*{rb}"), rc),
                266 => assign!(d, ab, format!("{ra}+{rb}"), rc),
                284 => assign!(a, db, format!("~({rd}^{rb})"), rc),
                316 => assign!(a, db, format!("{rd}^{rb}"), rc),
                339 | 467 => {
                    let spr = (b << 5) | a;
                    let name = match spr {
                        1 => "s->xer".into(),
                        8 => "s->lr".into(),
                        9 => "s->ctr".into(),
                        912..=919 => format!("s->gqr[{}]", spr - 912),
                        _ => return Err(bad()),
                    };
                    if x == 339 {
                        assign!(d, 0, name, false)
                    } else {
                        c = format!("{name}={rd};");
                        reads = mask(d)
                    }
                }
                412 => assign!(a, db, format!("{rd}|~{rb}"), rc),
                444 => assign!(a, db, format!("{rd}|{rb}"), rc),
                459 | 491 => {
                    c = format!("if(!{rb}){{s->fault=1;}}else ");
                    let expr = if x == 459 {
                        format!("{ra}/{rb}")
                    } else {
                        format!("(u32)((i64)(i32){ra}/(i32){rb})")
                    };
                    assign!(d, ab, expr, rc)
                }
                476 => assign!(a, db, format!("~({rd}&{rb})"), rc),
                536 => assign!(a, db, format!("({rb}&32u)?0u:{rd}>>({rb}&31u)"), rc),
                792 => assign!(a, db, format!("ppc_sraw(s,{rd},{rb})"), rc),
                824 => assign!(a, mask(d), format!("ppc_sraw(s,{rd},{b})"), rc),
                922 => assign!(a, mask(d), format!("(u32)(i16){rd}"), rc),
                954 => assign!(a, mask(d), format!("(u32)(i8){rd}"), rc),
                _ => return Err(bad()),
            }
        }
        _ => return Err(bad()),
    }
    Ok(Step {
        len: 4,
        c,
        flow,
        reads,
        writes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(bytes: &mut [u8], off: usize, n: u32) {
        bytes[off..off + 4].copy_from_slice(&n.to_be_bytes());
    }
    fn dol_sample() -> Vec<u8> {
        let mut v = vec![0; 0x108];
        for (offset, n) in [
            (0, 0x100),
            (28, 0x104),
            (72, 0x80003100),
            (100, 0x80003108),
            (144, 4),
            (172, 4),
            (216, 0x80003104),
            (220, 12),
            (224, 0x80003100),
            (256, 0x4e800020),
            (260, 0xdeadbeef),
        ] {
            put(&mut v, offset, n);
        }
        v
    }
    #[test]
    fn dol_preserves_initialized_data_inside_bss() {
        let mut d = dol_sample();
        let image = load(&d).unwrap();
        assert_eq!(image.entry, 0x80003100);
        assert_eq!(image.bytes(0x80003104).unwrap(), &[0; 4]);
        assert_eq!(
            word(image.bytes(0x80003108).unwrap(), 0).unwrap(),
            0xdeadbeef
        );
        assert_eq!(image.bytes(0x8000310c).unwrap(), &[0; 4]);
        for n in 0..d.len() {
            assert!(load(&d[..n]).is_err())
        }
        put(&mut d, 100, 0x80003102);
        assert!(load(&d).is_err());
        put(&mut d, 100, 0x80003108);
        put(&mut d, 220, u32::MAX);
        assert!(load(&d).is_err());
    }
    fn module() -> Vec<u8> {
        let mut d = vec![0; 0xa0];
        for (i, v) in [
            (0, 1),
            (12, 3),
            (16, 0x40),
            (28, 1),
            (32, 12),
            (36, 0x80),
            (40, 0x78),
            (44, 8),
            (48, 0x01000000),
            (0x48, 0x61),
            (0x4c, 16),
            (0x54, 12),
            (0x60, 0x48000001),
            (0x68, 0x4e800020),
            (0x78, 1),
            (0x7c, 0x80),
            (0x80, 0xca01),
            (0x88, 0x0a01),
            (0x8c, 8),
            (0x90, 0x40102),
            (0x94, 4),
            (0x98, 0xcb00),
        ] {
            put(&mut d, i, v);
        }
        d
    }
    #[test]
    fn rel_maps_bss_patches_branch_and_fails_on_unresolved_module() {
        let mut m = module();
        let image = load(&m).unwrap();
        let start = DEFAULT_REL_BASE + 0x60;
        assert_eq!(image.entry, start);
        assert!(
            matches!(lift(image.bytes(start).unwrap(),start).unwrap().flow,Flow::Call(t) if t==start+8)
        );
        assert_eq!(
            word(image.bytes(start).unwrap(), 4).unwrap(),
            DEFAULT_REL_BASE + 0xa4
        );
        assert_eq!(image.bytes(DEFAULT_REL_BASE + 0xa0).unwrap(), &[0; 12]);
        for n in 0..m.len() {
            assert!(load(&m[..n]).is_err())
        }
        put(&mut m, 0x78, 2);
        assert!(load(&m).is_err());
        put(&mut m, 0x78, 0);
        put(&mut m, 0x8c, 0x80003100);
        assert_eq!(word(load(&m).unwrap().bytes(start).unwrap(), 4).unwrap(), 4);
        put(&mut m, 0x88, 0x7fff0a01);
        assert!(load(&m).is_err());
    }
    #[test]
    fn ppc_covers_lane_math_and_memory() {
        // ps_add f1,f2,f3 and psq_l f1,-4(r4),1,2.
        let ps = lift(&0x1022182au32.to_be_bytes(), 0).unwrap();
        assert!(ps.c.contains("s->f[2][1]+s->f[3][1]"));
        let q = lift(&0xe024affcu32.to_be_bytes(), 0).unwrap();
        assert_eq!((q.reads, q.writes), (mask(4), 0));
        assert!(q.c.contains("pq_transfer(s,ea,1,2,1,0)"));
        assert!(lift(&0x1022182bu32.to_be_bytes(), 0).is_err());
        assert!(lift(&0u32.to_be_bytes(), 0).is_err());
    }
}

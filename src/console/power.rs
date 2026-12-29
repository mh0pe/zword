//! Big-endian PowerPC for GameCube and Wii. Memory is byte addressed.
//! REL modules use a caller-supplied load base. Module zero references
//! are absolute; external REL imports are rejected rather than guessed.
//! See https://wiki.axiodl.com/index.php/REL_(File_Format) and IBM 750CL
//! User's Manual, paired-single instructions and quantization registers.
//! Other instruction descriptions and bit layouts: IBM PowerPC 750CL
//! RISC Microprocessor User's Manual (2007), §§2 and 12, especially
//! "Load and Store with Byte-Reverse", "Branch", "Move Condition Register
//! Field" and "Trap Word". https://fail0verflow.com/media/files/ppc_750cl.pdf
//! SPR numbers: https://wiibrew.org/wiki/Broadway/Registers
//! FPSCR summary fields: The PowerPC Architecture, Book I, §4.2.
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

/// A second instruction view for real-mode MEM1 fetches following rfi.
/// Keep physical PCs intact so branches and link registers use low addresses.
/// No data sections, MMIO or MEM2 aliases are inferred here.
pub fn dol_mem1_text(data: &[u8]) -> Res<Image> {
    let checked = dol(data)?;
    let mut image = Image {
        entry: checked.entry.wrapping_sub(0x8000_0000),
        sections: vec![],
        symbols: Default::default(),
    };
    for i in 0..7 {
        let n = word(data, 0x90 + i * 4)? as usize;
        if n == 0 {
            continue;
        }
        let va = word(data, 0x48 + i * 4)?;
        if va < 0x8000_0000 || va as u64 + n as u64 > 0x8180_0000 {
            return Err("DOL text outside cached MEM1".into());
        }
        let src = word(data, i * 4)? as usize;
        add(&mut image, va - 0x8000_0000, n, Some(span(data, src, n)?))?;
    }
    Ok(image)
}

#[test]
fn physical_text_preserves_offsets_and_omits_data() {
    let mut data = vec![0; 0x108];
    let mut put = |offset: usize, value: u32| {
        data[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    };
    put(0, 0x100);
    put(0x48, 0x8000_3100);
    put(0x90, 4);
    put(0xe0, 0x8000_3100);
    put(0x1c, 0x104);
    put(0x64, 0x8000_3200);
    put(0xac, 4);
    put(0x100, 0x4e80_0020);
    let image = dol_mem1_text(&data).unwrap();
    assert_eq!(image.entry, 0x3100);
    assert_eq!(image.bytes(0x3100), Some(&data[0x100..0x104]));
    assert!(image.bytes(0x3200).is_none());
    data[0x48..0x4c].copy_from_slice(&0x9000_3100u32.to_be_bytes());
    data[0xe0..0xe4].copy_from_slice(&0x9000_3100u32.to_be_bytes());
    assert!(dol_mem1_text(&data).is_err());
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
#include <stdatomic.h>
static inline u32 ppc_bswap32(u32 v) {
    return (v<<24)|((v&0xff00u)<<8)|((v>>8)&0xff00u)|(v>>24);
}
static inline u16 ppc_bswap16(u16 v) {
    return (u16)((v<<8)|(v>>8));
}
static inline int ppc_trap(u32 to, u32 a, u32 b) {
    return ((to&16) && ((i32)a<(i32)b)) || ((to&8) && ((i32)a>(i32)b)) ||
           ((to&4) && a==b) || ((to&2) && a<b) || ((to&1) && a>b);
}
static inline u32 ppc_fp_summary(u32 bits) {
    // FEX/VX are derived, not writable. AIX numbering starts at bit 0
    // (the MSB). Status bits 2..6 correspond to enables 24..28.
    bits &= ~0x60000000u;
    if(bits & 0x01f80700u) bits |= 0x20000000u;
    if((bits>>22) & bits & 0xf8u) bits |= 0x40000000u;
    return bits;
}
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

/// A load remains a runtime dependency even if its address is statically
/// known. The loaded pointer can be different on every invocation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Slot {
    load_pc: u32,
    base: u32,
    offset: i32,
    address: Option<u32>,
}

#[derive(Copy, Clone, Default)]
struct Value {
    fixed: Option<u32>,
    slot: Option<Slot>,
}
impl Value {
    fn number(v: u32) -> Self {
        Self {
            fixed: Some(v),
            slot: None,
        }
    }
    fn maybe(v: Option<u32>) -> Self {
        Self {
            fixed: v,
            slot: None,
        }
    }
}

/// Evaluate one valid fallthrough path to an indirect call or jump. When
/// collecting guarded evidence, a conditional branch's fallthrough edge
/// can contribute, but a call is always a barrier.
fn trace_target(img: &Image, pc: u32, predecessors: &[u32], guarded: bool) -> Option<Value> {
    let branch = word(img.bytes(pc)?, 0).ok()?;
    let use_ctr = match branch {
        0x4e80_0420 | 0x4e80_0421 => true,
        0x4e80_0021 => false,
        _ => return None,
    };
    let unknown = Value::default();
    let mut regs = [unknown; 32];
    let (mut lr, mut ctr) = (unknown, unknown);
    let path = &predecessors[..predecessors.len().min(64)];
    for (idx, &addr) in path.iter().enumerate().rev() {
        let next = if idx == 0 { pc } else { path[idx - 1] };
        if addr.checked_add(4)? != next {
            return None;
        }
        let bytes = img.bytes(addr)?;
        let step = lift(bytes, addr).ok()?;
        let w = word(bytes, 0).ok()?;
        let d = (w >> 21 & 31) as usize;
        let a = (w >> 16 & 31) as usize;
        let b = (w >> 11 & 31) as usize;
        let x = w >> 1 & 1023;
        let spr = b * 32 + a;
        let imm = w & 65535;
        match step.flow {
            Flow::Next => {}
            Flow::Branch(_, _) if guarded && w >> 26 == 16 && w & 1 == 0 => {
                if d & 4 == 0 {
                    ctr = unknown;
                }
                continue;
            }
            _ => return None,
        }
        let before = regs;
        let base = if a == 0 { Some(0u32) } else { before[a].fixed };
        let mut written = step.writes;
        while written != 0 {
            regs[written.trailing_zeros() as usize] = unknown;
            written &= written - 1;
        }
        match w >> 26 {
            14 | 15 => {
                let delta = if w >> 26 == 14 {
                    w as i16 as u32
                } else {
                    imm << 16
                };
                regs[d] = if delta == 0 && a != 0 {
                    before[a]
                } else {
                    Value::maybe(base.map(|v| v.wrapping_add(delta)))
                };
            }
            16 | 18 => {
                if w & 1 == 0 || branch_target(addr, w) != next {
                    return None;
                }
                lr = Value::number(next);
                if w >> 26 == 16 && d & 4 == 0 {
                    ctr = unknown;
                }
            }
            24..=29 => {
                let val = if w >> 26 & 1 != 0 { imm << 16 } else { imm };
                regs[a] = Value::maybe(before[d].fixed.map(|v| match w >> 26 {
                    24 | 25 => v | val,
                    26 | 27 => v ^ val,
                    _ => v & val,
                }));
            }
            31 if x == 467 => match spr {
                8 => lr = before[d],
                9 => ctr = before[d],
                _ => {}
            },
            31 if x == 339 => {
                regs[d] = match spr {
                    8 => lr,
                    9 => ctr,
                    _ => unknown,
                }
            }
            31 if x == 444 && b == d => regs[a] = before[d],
            31 if x == 444 => {
                regs[a] = Value::maybe(before[d].fixed.zip(before[b].fixed).map(|(x, y)| x | y))
            }
            31 if x == 266 => {
                regs[d] = Value::maybe(
                    before[a]
                        .fixed
                        .zip(before[b].fixed)
                        .map(|(x, y)| x.wrapping_add(y)),
                )
            }
            31 if x == 316 && b == d => regs[a] = Value::number(0),
            32 if guarded => {
                let offset = w as i16 as i32;
                let address = base.map(|v| v.wrapping_add(offset as u32));
                regs[d].slot = Some(Slot {
                    load_pc: addr,
                    base: a as u32,
                    offset,
                    address,
                });
            }
            31 if guarded && x == 23 => {
                if let Some(delta) = before[b].fixed {
                    regs[d].slot = Some(Slot {
                        load_pc: addr,
                        base: a as u32,
                        offset: delta as i32,
                        address: base.map(|v| v.wrapping_add(delta)),
                    });
                }
            }
            _ => {}
        }
    }
    Some(if use_ctr { ctr } else { lr })
}

/// Resolve an unconditional bctr/bctrl/blrl from a verified straight-line
/// predecessor chain (nearest PC first). The CFG pass must ensure that
/// execution cannot enter in the middle, or intersect all incoming results.
/// Never fold a load: guest memory, including DOL sections, is mutable.
pub fn resolve_path(img: &Image, pc: u32, predecessors: &[u32]) -> Option<u32> {
    let target = trace_target(img, pc, predecessors, false)?.fixed? & !3;
    img.bytes(target)?.get(..4)?;
    Some(target)
}

/// Observed indirect callback source (load PC, base, displacement). Register
/// zero means an absolute displacement as in the PowerPC D-form. This is
/// evidence at the load, not a statement about register contents at dispatch.
pub fn callback_slot(img: &Image, pc: u32, predecessors: &[u32]) -> Option<(u32, u32, i32)> {
    let slot = trace_target(img, pc, predecessors, true)?.slot?;
    Some((slot.load_pc, slot.base, slot.offset))
}

// Finite-domain propagation for Gekko/Broadway switches. The byte-loaded
// and range-checked indices below are bounds only on the observed path.
// A target recovered from image data is always speculative, even if the
// table has only one entry. We never seed from arbitrary pointer scans.
const MAX_CASES: usize = 256;
type Domain = Option<Vec<u32>>;

fn combine(left: &Domain, right: &Domain, op: impl Fn(u32, u32) -> u32) -> Domain {
    let (left, right) = (left.as_ref()?, right.as_ref()?);
    if left.len() * right.len() > MAX_CASES {
        return None;
    }
    let mut out = Vec::with_capacity(left.len() * right.len());
    for &a in left {
        for &b in right {
            out.push(op(a, b));
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

fn switch_targets(img: &Image, pc: u32, path: &[u32]) -> Vec<u32> {
    let insn = |addr| word(img.bytes(addr)?, 0).ok();
    if !matches!(insn(pc), Some(0x4e80_0420 | 0x4e80_0421)) {
        return vec![];
    }
    let mut regs: [Domain; 32] = std::array::from_fn(|_| None);
    let mut ctr: Domain = None;
    let mut from_table = [false; 32];
    let path = &path[..path.len().min(32)];
    for (i, &addr) in path.iter().enumerate().rev() {
        let next = if i == 0 { pc } else { path[i - 1] };
        let Some(w) = insn(addr) else { return vec![] };
        if addr.checked_add(4) != Some(next) {
            return vec![];
        }
        let op = w >> 26;
        let d = (w >> 21 & 31) as usize;
        let a = (w >> 16 & 31) as usize;
        let b = (w >> 11 & 31) as usize;
        let x = w >> 1 & 1023;
        let imm = w & 65535;
        match op {
            10 if d & 3 == 0 => {}
            16 if w & 1 == 0 => {
                if d & 4 == 0 {
                    ctr = None
                }
                // cmplwi crN,rI,N immediately before bgt crN,... .
                // Fallthrough constrains unsigned rI to [0,N].
                if d & 30 == 12
                    && a & 3 == 1
                    && let Some(cmp) = path.get(i + 1).and_then(|&p| insn(p))
                    && cmp >> 26 == 10
                    && (cmp >> 21 & 31) as usize == a - 1
                    && (cmp & 65535) < MAX_CASES as u32
                {
                    regs[(cmp >> 16 & 31) as usize] = Some((0..=(cmp & 65535)).collect());
                    from_table[(cmp >> 16 & 31) as usize] = false;
                }
            }
            14 | 15 => {
                let add = if op == 14 { w as i16 as u32 } else { imm << 16 };
                from_table[d] = a != 0 && from_table[a];
                regs[d] = if a == 0 {
                    Some(vec![add])
                } else {
                    regs[a]
                        .as_ref()
                        .map(|v| v.iter().map(|i| i.wrapping_add(add)).collect())
                };
            }
            21 => {
                from_table[a] = from_table[d];
                let mb = w >> 6 & 31;
                let me = w >> 1 & 31;
                let lo = u32::MAX >> mb;
                let hi = u32::MAX << (31 - me);
                let mask = if mb <= me { lo & hi } else { lo | hi };
                regs[a] = regs[d].as_ref().map(|src| {
                    let mut values = src
                        .iter()
                        .map(|v| v.rotate_left(b as u32) & mask)
                        .collect::<Vec<_>>();
                    values.sort_unstable();
                    values.dedup();
                    values
                });
            }
            24 | 25 => {
                from_table[a] = from_table[d];
                let bits = if op == 24 { imm } else { imm << 16 };
                regs[a] = regs[d]
                    .as_ref()
                    .map(|src| src.iter().map(|v| v | bits).collect());
            }
            34 => {
                regs[d] = Some((0..256).collect());
                from_table[d] = false;
            } // lbz
            31 if x == 23 && w & 1 == 0 => {
                // lwzx
                let addresses = if a == 0 {
                    regs[b].clone()
                } else {
                    combine(&regs[a], &regs[b], u32::wrapping_add)
                };
                regs[d] = addresses.and_then(|cells| {
                    let mut targets = Vec::with_capacity(cells.len());
                    for cell in cells {
                        if cell & 3 != 0 {
                            return None;
                        }
                        targets.push(insn(cell)?);
                    }
                    Some(targets)
                });
                from_table[d] = regs[d].is_some();
            }
            31 if x == 266 => {
                regs[d] = combine(&regs[a], &regs[b], u32::wrapping_add);
                from_table[d] = from_table[a] || from_table[b];
            }
            31 if x == 444 && b == d => {
                regs[a] = regs[d].clone();
                from_table[a] = from_table[d];
            }
            31 if x == 467 && a == 9 && b == 0 && w & 1 == 0 => {
                ctr = if from_table[d] { regs[d].clone() } else { None };
            }
            _ => {
                // A predecessor outside the local switch slice supplies no
                // assumptions. Start over at the next address.
                regs.fill(None);
                ctr = None;
                from_table.fill(false);
            }
        }
    }
    let mut targets = ctr.unwrap_or_default();
    targets.retain(|&a| a != 0 && a & 3 == 0 && img.bytes(a).is_some_and(|b| lift(b, a).is_ok()));
    targets.sort_unstable();
    targets.dedup();
    targets
}

/// A concrete image pointer can seed the graph, but never removes an
/// unresolved edge. Only a runtime target check can validate the callee.
pub fn candidates(img: &Image, pc: u32, predecessors: &[u32]) -> Vec<u32> {
    let candidate = || -> Option<u32> {
        let value = trace_target(img, pc, predecessors, true)?;
        let target = if let Some(addr) = value.fixed {
            addr
        } else {
            let location = value.slot?.address?;
            if location & 3 != 0 {
                return None;
            }
            word(img.bytes(location)?, 0).ok()?
        } & !3;
        if target == 0 {
            return None;
        }
        lift(img.bytes(target)?, target).ok()?;
        Some(target)
    };
    candidate().map_or_else(|| switch_targets(img, pc, predecessors), |t| vec![t])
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
        17 if w == 0x4400_0002 => {
            // The console runtime owns the syscall vector and the return.
            // The service receives the instruction PC and full machine state.
            flow = Flow::Service("ppc.sc".into());
        }
        19 if w == 0x4c00_0064 => {
            // rfi is not an ordinary function return. SRR0 and SRR1 must
            // have been initialized explicitly, either by the caller or
            // mtsrr0/mtsrr1. Restore only the execution-state fields saved
            // in SRR1 (IBM 750CL manual, pp. 162-166); allow EE, PR and RI
            // to change by default. Translation changes need an explicit
            // platform check of the installed mappings before dispatch.
            flow = Flow::Indirect("s->ppc_srr0 & ~3u".into());
            c = "u32 restored=(s->ppc_msr&~0x07c0ffffu)|(s->ppc_srr1&0x07c0ffffu);
               if((s->ppc_srr_valid&3u)!=3u || (s->ppc_msr&0x4000u) ||
                  ((restored^s->ppc_msr)&~0xc032u) || (restored&1u)) s->fault=1;
               else if (((restored^s->ppc_msr)&0x30u) &&
                       (!s->service || s->service(s,\"ppc.rfi.translation\",restored))) s->fault=1;
               else {s->ppc_msr=restored; atomic_thread_fence(memory_order_seq_cst);}"
                .into();
        }
        31 if x == 982 && d == 0 && w & 1 == 0 => {
            // Compiled code is immutable. An instruction-cache invalidation
            // must go through a runtime which can revalidate the code page.
            let base = if a == 0 { "0u" } else { &ra };
            reads = mask(b) | if a == 0 { 0 } else { mask(a) };
            c = format!(
                r#"u32 block=({base}+{rb})&~31u; if(!s->service||s->service(s,"ppc.icbi",block)){{if(!s->fault)s->fault=10;}}"#
            );
            flow = Flow::Service("ppc.icbi".into());
        }
        31 if matches!(x, 339 | 467) && b == 0 && matches!(a, 26 | 27) && w & 1 == 0 => {
            let name = format!("s->ppc_srr{}", a - 26);
            let bit = 1u32 << (a - 26);
            if x == 339 {
                c.push_str(&format!(
                    "if((s->ppc_msr&0x4000u)||!(s->ppc_srr_valid&{bit}u)) {{s->fault=1;}} else "
                ));
            } else {
                c.push_str("if(s->ppc_msr&0x4000u) {s->fault=1;} else ");
            }
            if x == 339 {
                assign!(d, 0, name, false)
            } else {
                reads = mask(d);
                c.push_str(&format!("{{{name}={rd};s->ppc_srr_valid|={bit}u;}}"))
            }
        }
        31 if matches!(x, 339 | 467) && b == 0 && matches!(a, 18 | 19) && w & 1 == 0 => {
            let reg = if a == 18 {
                "s->ppc_dsisr"
            } else {
                "s->ppc_dar"
            };
            c.push_str("if(s->ppc_msr&0x4000u) {s->fault=1;} else ");
            if x == 339 {
                assign!(d, 0, reg, false)
            } else {
                reads = mask(d);
                c.push_str(&format!("{reg}={rd};"))
            }
        }
        31 if x == 467 && b == 8 && matches!(a, 28 | 29) && w & 1 == 0 => {
            reads = mask(d);
            let source = if a == 28 {
                format!("(s->ppc_tb & 0xffffffff00000000ULL) | {rd}")
            } else {
                format!("((u64){rd}<<32) | (u32)s->ppc_tb")
            };
            c = format!("if(s->ppc_msr&0x4000u) s->fault=1; else s->ppc_tb={source};");
        }
        31 if x == 339 && matches!(b * 32 + a, 920 | 1008 | 1011 | 1017) && w & 1 == 0 => {
            // Guest input snapshots, never host hardware state.
            let reg = match b * 32 + a {
                920 => "ppc_hid2",
                1008 => "ppc_hid0",
                1011 => "ppc_hid4",
                _ => "ppc_l2cr",
            };
            c.push_str("if(s->ppc_msr&0x4000u) {s->fault=1;} else ");
            assign!(d, 0, format!("s->{reg}"), false);
        }
        31 if x == 339 && matches!(b*32+a,22|921|936..=942|952..=958) && w & 1 == 0 => {
            // DEC, WPAR and performance registers track events outside the
            // instruction model. The read callback receives the GPR index
            // and must supply its value. See IBM 750CL manual pp. 71, 115.
            let spr = b * 32 + a;
            let name = format!("ppc.mfspr.{spr}");
            writes = mask(d);
            if !(936..=942).contains(&spr) {
                c.push_str("if(s->ppc_msr&0x4000u) s->fault=1; else ")
            }
            c.push_str(&format!(
                r#"if(!s->service||s->service(s,"{name}",{d}u)){{if(!s->fault)s->fault=10;}}"#
            ));
            flow = Flow::Service(name);
        }
        31 if x == 210 && a < 16 && b == 0 && w & 1 == 0 => {
            let name = format!("ppc.mtsr.{a}");
            reads = mask(d);
            c = format!(
                r#"if(s->ppc_msr&0x4000u) s->fault=1; else if(!s->service||s->service(s,"{name}",{rd})){{if(!s->fault)s->fault=10;}}"#
            );
            flow = Flow::Service(name);
        }
        31 if x == 467
            && matches!(b * 32 + a, 22 | 528..=543 | 560..=575 | 920 | 921 | 952..=958 | 1008 | 1011 | 1017)
            && w & 1 == 0 =>
        {
            let name = format!("ppc.mtspr.{}", b * 32 + a);
            reads = mask(d);
            c = format!(
                r#"if(s->ppc_msr&0x4000u) s->fault=1; else if(!s->service||s->service(s,"{name}",{rd})){{if(!s->fault)s->fault=10;}}"#
            );
            flow = Flow::Service(name);
        }
        63 if matches!(x, 38 | 70) && d >= 24 && a == 0 && b == 0 => {
            // mtfsb1/mtfsb0 of FPSCR control bits (not exception fields).
            // #29 is non-IEEE mode. Record it, but reject subsequent math
            // if the guest mode differs from the numeric replay profile.
            let bit = 1u32 << (31 - d);
            let op = if x == 38 { "|" } else { "&~" };
            c = format!("s->ppc_fpscr=ppc_fp_summary(s->ppc_fpscr{op}{bit}u);");
            if w & 1 != 0 {
                c.push_str(" if(s->ppc_fp_dirty) s->fault=1; else ppc_cr(s,1,s->ppc_fpscr>>28);")
            }
        }
        63 if x == 583 && a == 0 && b == 0 => {
            // mffs: the low word is the FPSCR. Never return stale flags.
            c = format!(
                "if(s->ppc_fp_dirty) s->fault=1; else {{u64 raw=0xfff8000000000000ULL|s->ppc_fpscr; memcpy(&s->f[{d}][0],&raw,8);}}"
            );
            if w & 1 != 0 {
                c.push_str(" if(!s->fault) ppc_cr(s,1,s->ppc_fpscr>>28);")
            }
        }
        63 if x == 711 && w & 0x02010000 == 0 => {
            // mtfsf. A full restore makes the status known again. Otherwise
            // unmodeled arithmetic may have affected an unselected field.
            let mut fields = 0u32;
            for field in 0..8 {
                if w & (1u32 << (17 + field)) != 0 {
                    fields |= 15u32 << (field * 4);
                }
            }
            c = format!(
                "u64 raw; memcpy(&raw,&s->f[{b}][0],8); s->ppc_fpscr=ppc_fp_summary((s->ppc_fpscr&~{fields}u)|((u32)raw&{fields}u));"
            );
            if fields == u32::MAX {
                c.push_str(" s->ppc_fp_dirty=0;")
            }
            if w & 1 != 0 {
                c.push_str(" if(s->ppc_fp_dirty) s->fault=1; else ppc_cr(s,1,s->ppc_fpscr>>28);")
            }
        }
        3 | 31 if op == 3 || (x == 4 && w & 1 == 0) => {
            // twi/tw; a taken trap is terminal, never fall through it.
            reads = mask(a);
            let rhs = if op == 3 {
                format!("{si}u")
            } else {
                reads |= mask(b);
                rb
            };
            if d & 28 == 28 || d & 7 == 7 || (op == 31 && a == b && d & 4 != 0) {
                c = "s->fault=9;".into();
                flow = Flow::Trap;
            } else {
                c = format!("if(ppc_trap({d},{ra},{rhs})) s->fault=9;");
            }
        }
        31 if x == 83 && a == 0 && b == 0 && w & 1 == 0 => {
            // mfmsr. The replay profile has no asynchronous interrupts and
            // supplies the initial MSR explicitly. PR=1 disallows this access.
            c.push_str("if (s->ppc_msr&0x4000u) {s->fault=1;} else ");
            assign!(d, 0, "s->ppc_msr", false);
        }
        31 if x == 146 && a == 0 && b == 0 && w & 1 == 0 => {
            // mtmsr: only EE changes are modeled. Do not silently continue
            // with an altered memory translation, privilege or byte order.
            reads = mask(d);
            c = format!(
                "if((s->ppc_msr&0x4000u)||((s->ppc_msr^{rd})&~0x8000u)) s->fault=1; else s->ppc_msr={rd};"
            );
        }
        31 if x == 371 && w & 1 == 0 => {
            // mftb and mftbu sample the same replay clock.
            match (b << 5) | a {
                268 => assign!(d, 0, "(u32)s->ppc_tb", false),
                269 => assign!(d, 0, "(u32)(s->ppc_tb>>32)", false),
                _ => return Err(bad()),
            }
        }
        31 if matches!(x, 339 | 467) && b == 8 && (16..=19).contains(&a) && w & 1 == 0 => {
            // SPRG0..SPRG3 are supervisor scratch registers.
            let name = format!("s->ppc_sprg[{}]", a - 16);
            c.push_str("if(s->ppc_msr&0x4000u) {s->fault=1;} else ");
            if x == 339 {
                assign!(d, 0, name, false)
            } else {
                reads = mask(d);
                c.push_str(&format!("{name}={rd};"))
            }
        }
        19 if x == 0 && d & 3 == 0 && a & 3 == 0 && b == 0 && w & 1 == 0 => {
            // mcrf
            c = format!("ppc_cr(s,{},(s->cr>>{})&15u);", d >> 2, 28 - a);
        }
        31 if x == 512 && d & 3 == 0 && a == 0 && b == 0 && w & 1 == 0 => {
            // mcrxr copies SO/OV/CA into the selected CR field and clears them.
            c = format!(
                "ppc_cr(s,{},(s->xer>>28)&14u); s->xer&=0x1fffffffu;",
                d >> 2
            );
        }
        31 if matches!(x, 534 | 662 | 790 | 918) && w & 1 == 0 => {
            let base = if a == 0 { "0u" } else { &ra };
            c = format!("u32 ea={base}+{rb}; ");
            reads = mask(b) | if a == 0 { 0 } else { mask(a) };
            if x == 534 || x == 790 {
                let size = if x == 534 { 32 } else { 16 };
                c.push_str(&format!("{rd}=ppc_bswap{size}(rd{size}(s,ea));"));
                writes = mask(d);
            } else {
                let size = if x == 662 { 32 } else { 16 };
                c.push_str(&format!("wr{size}(s,ea,ppc_bswap{size}((u{size}){rd}));"));
                reads |= mask(d);
            }
        }
        31 if x == 1014 && w & 1 == 0 && d == 0 => {
            // dcbz: this replay domain has normal, cacheable RAM only.
            let base = if a == 0 { "0u" } else { &ra };
            reads = mask(b) | if a == 0 { 0 } else { mask(a) };
            c = format!(
                "u32 block=({base}+{rb})&~31u; if(z_in(s,block,32)) memset(s->mem+(block-s->base),0,32);"
            );
        }
        31 if matches!(x, 54 | 86 | 470) && w & 1 == 0 && d == 0 => {
            // dcbst/dcbf/dcbi. There is one synchronous RAM image; there
            // are no stale or dirty lines, or other processors and devices.
            // Preserve ordering and require a mapped cacheable block.
            let base = if a == 0 { "0u" } else { &ra };
            reads = mask(b) | if a == 0 { 0 } else { mask(a) };
            if x == 470 {
                c.push_str("if(s->ppc_msr&0x4000u) s->fault=1; ")
            }
            c.push_str(&format!("u32 block=({base}+{rb})&~31u; if(z_in(s,block,32)) atomic_thread_fence(memory_order_seq_cst);"));
        }
        31 if matches!(x, 246 | 278) && w & 1 == 0 && d == 0 => {
            // dcbtst/dcbt hints must not generate a guest address fault.
            let base = if a == 0 { "0u" } else { &ra };
            reads = mask(b) | if a == 0 { 0 } else { mask(a) };
            let store = u8::from(x == 246);
            c = format!(
                "u32 delta=({base}+{rb})-s->base; if(s->mem&&delta<s->size) __builtin_prefetch(s->mem+delta,{store},1);"
            );
        }
        31 if matches!(w, 0x7c00_04ac | 0x7c00_06ac) => {
            // sync/eieio. The replay memory domain is a single CPU and a
            // synchronous guest RAM buffer. No device bus accesses are allowed.
            c = "atomic_thread_fence(memory_order_seq_cst);".into()
        }
        19 if w == 0x4c00_012c => {
            // isync. Translated instructions are immutable during replay.
            c = "atomic_signal_fence(memory_order_seq_cst);".into()
        }
        4 | 59 | 63 => {
            let body = fp(w)?;
            let move_only = op != 59
                && (matches!(x, 40 | 72 | 136 | 264)
                    || (op == 4 && matches!(x, 528 | 560 | 592 | 624))
                    || x & 31 == 23);
            if move_only {
                c = body
            } else {
                // Do not report fabricated exception state or apply the
                // host rounding mode for a non-default guest configuration.
                // fctiwz always truncates. With NI enabled the smallest
                // magnitudes can flush to zero, which still gives zero
                // after integer truncation. Exception enables still fault.
                let mask = if op == 63 && x == 15 { 0xf8 } else { 0xff };
                c = format!("if(s->ppc_fpscr&{mask}u) s->fault=1; else {{s->ppc_fp_dirty=1; {body}}}");
            }
        }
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
            if op == 16 && link && branch_target(pc, w) == pc.wrapping_add(4) {
                // LR receives CIA+4 whether or not the branch is taken.
                c.push_str(&format!("s->lr={}u;", pc.wrapping_add(4)));
                return Ok(Step {
                    len: 4,
                    c,
                    flow: Flow::Next,
                    reads,
                    writes,
                });
            }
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

    fn code(words: &[u32]) -> Image {
        let entry = 0x8000_0000;
        let section = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        Image {
            entry,
            sections: vec![(entry, section)],
            symbols: Default::default(),
        }
    }

    #[test]
    fn ctr_requires_proven_setup_and_does_not_fold_memory() {
        // lis r12,0x8000; ori r12,r12,16; mtctr r12; bctrl; blr
        let mut body = [0x3d808000, 0x618c0010, 0x7d8903a6, 0x4e800421, 0x4e800020];
        let img = code(&body);
        let base = img.entry;
        let path = [base + 8, base + 4, base];
        assert_eq!(resolve_path(&img, base + 12, &path), Some(base + 16));
        assert_eq!(resolve_path(&img, base + 12, &path[..2]), None);
        assert_eq!(resolve_path(&img, base + 12, &[base + 8, base]), None);
        body[1] = 0x818c0010; // lwz r12,16(r12)
        assert_eq!(resolve_path(&code(&body), base + 12, &path), None);
        body[1] = 0x48000008;
        assert_eq!(resolve_path(&code(&body), base + 12, &path), None);
        body[1] = 0x618c0020; // unmapped
        assert_eq!(resolve_path(&code(&body), base + 12, &path), None);
    }

    #[test]
    fn callbacks_have_evidence_but_no_static_binding() {
        // A nullable callback through a caller-supplied object.
        let base = 0x8000_0000;
        let img = code(&[
            0x80030104, 0x2f800000, 0x419e000c, 0x7c0903a6, 0x4e800421, 0x4e800020,
        ]);
        let path = [base + 12, base + 8, base + 4, base];
        assert_eq!(resolve_path(&img, base + 16, &path), None);
        assert_eq!(callback_slot(&img, base + 16, &path), Some((base, 3, 260)));
        assert!(candidates(&img, base + 16, &path).is_empty());
        // A mutable slot at an absolute address can only be a candidate.
        let img = code(&[
            0x3d808000,
            0x818c0014,
            0x7d8903a6,
            0x4e800421,
            0x4e800020,
            base + 16,
        ]);
        assert_eq!(resolve_path(&img, base + 12, &path[1..]), None);
        assert_eq!(candidates(&img, base + 12, &path[1..]), vec![base + 16]);
    }

    #[test]
    fn relative_switch_table_is_guarded_even_when_indices_are_bounded() {
        let base = 0x8000_0000;
        let path = (0..8).rev().map(|n| base + n * 4).collect::<Vec<u32>>();
        let mut body = vec![
            0x28090001, 0x4181005c, 0x3d008000, 0x5529103a, 0x39080040, 0x7d28482e, 0x7d294214,
            0x7d2903a6, 0x4e800420,
        ];
        body.resize(16, 0);
        body.extend([
            0x20, 0x24, 0x28, 0x28, 0x28, 0x28, 0x20, 0x20, 0x4e800020, 0x4e800020, 0x4e800020,
        ]);
        let img = code(&body);
        assert_eq!(resolve_path(&img, base + 32, &path), None);
        assert_eq!(
            candidates(&img, base + 32, &path),
            vec![base + 96, base + 100]
        );
        assert!(candidates(&img, base + 32, &path[..7]).is_empty());
        // lbz followed by a shift right by five: eight possible indices.
        body[..5].copy_from_slice(&[0x893f0000, 0x3d008000, 0x39080040, 0x5529d97e, 0x5529103a]);
        assert_eq!(
            candidates(&code(&body), base + 32, &path),
            vec![base + 96, base + 100, base + 104]
        );
    }

    #[test]
    fn pc_relative_address_capture_and_blrl() {
        // bcl 20,31,+4; mflr r0; addi r5,r0,0x14 (r0 means zero)
        // mtlr r5; blrl; blr. Immediate r0 addressing is not a register read.
        let mut body = [
            0x429f0005, 0x7c0802a6, 0x38a00014, 0x7ca803a6, 0x4e800021, 0x4e800020,
        ];
        let base = 0x8000_0000;
        let path = [base + 12, base + 8, base + 4, base];
        assert_eq!(resolve_path(&code(&body), base + 16, &path), None);
        body[1] = 0x7ca802a6; // mflr r5
        body[2] = 0x38a50010; // addi r5,r5,16
        assert_eq!(
            resolve_path(&code(&body), base + 16, &path),
            Some(base + 20)
        );
    }

    #[test]
    fn replay_domain_system_registers_and_cache_lines() {
        let decode = |w: u32| lift(&w.to_be_bytes(), 0x1000).unwrap();
        let msr = decode(0x7ce0_00a6);
        assert_eq!((msr.reads, msr.writes), (0, mask(7)));
        assert!(msr.c.contains("s->ppc_msr&0x4000u"));
        let set = decode(0x7ce0_0124);
        assert!(set.c.contains("&~0x8000u"));
        assert_eq!(set.reads, mask(7));
        assert!(decode(0x7c6d_42e6).c.contains("s->ppc_tb>>32"));
        assert!(decode(0x7c6c_42e6).c.contains("(u32)s->ppc_tb"));
        assert!(decode(0x7c70_42a6).c.contains("s->ppc_sprg[0]"));
        for (xo, size) in [(534u32, 32), (790, 16), (662, 32), (918, 16)] {
            let step = decode(0x7d20_4820 & !0x7fe | (xo << 1));
            assert!(step.c.contains(&format!("ppc_bswap{size}")));
            assert_eq!(step.reads, mask(9));
            assert_eq!(
                step.writes,
                if matches!(xo, 534 | 790) { mask(9) } else { 0 }
            );
        }
        assert!(decode(0x7c00_18ac).c.contains("z_in(s,block,32)"));
        assert!(decode(0x7c00_1fec).c.contains("memset"));
        assert!(matches!(decode(0x7fe0_0008).flow, Flow::Trap));
        assert!(matches!(decode(0x0c83_0000).flow, Flow::Next));
    }

    #[test]
    fn saved_state_and_external_effects_are_distinct() {
        let decode = |w: u32| lift(&w.to_be_bytes(), 0x1000).unwrap();
        for (insn, field) in [
            (0x7c70faa6, "ppc_hid0"),
            (0x7c79faa6, "ppc_l2cr"),
            (0x7c98e2a6, "ppc_hid2"),
            (0x7c7a03a6, "ppc_srr0"),
            (0x7d3c43a6, "ppc_tb"),
            (0x7c9302a6, "ppc_dar"),
        ] {
            let step = decode(insn);
            assert!(matches!(step.flow, Flow::Next));
            assert!(step.c.contains(field));
        }
        for (insn, name) in [
            (0x44000002, "ppc.sc"),
            (0x7c001fac, "ppc.icbi"),
            (0x7c78eba6, "ppc.mtspr.952"),
            (0x7d3603a6, "ppc.mtspr.22"),
        ] {
            assert!(matches!(decode(insn).flow,Flow::Service(s) if s==name));
        }
        assert!(decode(0xfc00048e).c.contains("ppc_fp_dirty"));
        assert!(decode(0xfdfe058e).c.contains("ppc_fp_dirty=0"));
        assert!(decode(0x1022182a).c.contains("ppc_fp_dirty=1"));
        assert!(decode(0xfc00001e).c.contains("ppc_fpscr&248u")); // fctiwz
        assert!(decode(0xfc00001c).c.contains("ppc_fpscr&255u")); // fctiw
        assert!(decode(0xffa0004c).c.contains("ppc_fpscr|4u"));
        assert!(decode(0xffa0008c).c.contains("ppc_fpscr&~4u"));
        assert!(decode(0x7c73faa6).c.contains("ppc_hid4"));
        assert!(matches!(decode(0x7c73fba6).flow,Flow::Service(k) if k=="ppc.mtspr.1011"));
        assert!(decode(0x7cb202a6).c.contains("ppc_dsisr"));
        assert!(matches!(decode(0x7c7ceba6).flow,Flow::Service(k) if k=="ppc.mtspr.956"));
        assert!(decode(0x7c7a03a6).c.contains("ppc_srr_valid|=1u"));
        let rfi = decode(0x4c000064);
        assert!(matches!(rfi.flow,Flow::Indirect(k) if k.contains("ppc_srr0")));
        assert!(rfi.c.contains("ppc_srr_valid&3u"));
        assert!(rfi.c.contains("ppc_srr1"));
    }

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

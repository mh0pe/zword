//! Convert a Cortex-M Intel HEX file to a sparse, analysis-only ELF32 view.
//! rustc --edition=2024 ihex_cortex_m.rs && ./ihex_cortex_m in.hex out.elf
//! Follow with zword inspect out.elf. No guessed bytes, RAM, or peripherals.
//! The Cortex-M architecture and vector table at the first address are explicit
//! assumptions. Program headers describe address mappings, not code boundaries.
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;

const MAX_TEXT: usize = 16 << 20;
const MAX_DATA: usize = 4 << 20;
const MAX_SPANS: usize = 64;
type Result<T> = std::result::Result<T, &'static str>;
struct Flash {
    ranges: BTreeMap<u32, Vec<u8>>,
    start: Option<u32>,
}
fn parse(text: &str) -> Result<Flash> {
    if !text.is_ascii() || text.len() > MAX_TEXT {
        return Err("invalid input size or encoding");
    }
    let mut spans = BTreeMap::<u32, Vec<u8>>::new();
    let mut start = None;
    let mut base: u32 = 0;
    let mut total = 0usize;
    let mut ended = false;
    for line in text.lines() {
        if ended {
            return Err("trailing record");
        }
        let raw = line.strip_prefix(':').ok_or("missing record delimiter")?;
        if raw.len() < 10
            || raw.len() > 520
            || raw.len() % 2 != 0
            || !raw.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("bad record length or digit");
        }
        let record: Vec<u8> = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).map_err(|_| "bad byte"))
            .collect::<Result<Vec<_>>>()?;
        let n = record[0] as usize;
        if n + 5 != record.len() || record.iter().fold(0u8, |v, b| v.wrapping_add(*b)) != 0 {
            return Err("count or checksum");
        }
        let off = u16::from_be_bytes([record[1], record[2]]) as u32;
        let bytes = &record[4..4 + n];
        match (record[3], off, n) {
            (0, _, 1..=255) => {
                total += n;
                if total > MAX_DATA || off + n as u32 > 65536 {
                    return Err("oversized or wrapping data record");
                }
                let a = base.checked_add(off).ok_or("address overflow")?;
                let end = a.checked_add(n as u32).ok_or("end address overflow")?;
                if let Some((&before, block)) = spans.range(..=a).next_back() {
                    if before + block.len() as u32 > a {
                        return Err("overlapping data");
                    }
                }
                if let Some((&after, _)) = spans.range(a..).next() {
                    if after < end {
                        return Err("overlapping data");
                    }
                }
                if spans.len() >= 131072 {
                    return Err("too many records");
                }
                spans.insert(a, bytes.to_vec());
            }
            (1, 0, 0) => ended = true,
            (ty @ (2 | 4), 0, 2) => {
                base = (u16::from_be_bytes([bytes[0], bytes[1]]) as u32)
                    << if ty == 2 { 4 } else { 16 }
            }
            (5, 0, 4) if start.is_none() => {
                start = Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
            _ => return Err("unsupported or malformed record"),
        }
    }
    if !ended || spans.is_empty() {
        return Err("missing EOF or data");
    }
    let mut ranges = BTreeMap::<u32, Vec<u8>>::new();
    for (a, b) in spans {
        if let Some(mut prev) = ranges.last_entry() {
            if *prev.key() + prev.get().len() as u32 == a {
                prev.get_mut().extend(b);
                continue;
            }
        }
        if ranges.len() >= MAX_SPANS {
            return Err("too many disjoint ranges");
        }
        ranges.insert(a, b);
    }
    Ok(Flash { ranges, start })
}
fn elf(f: &Flash) -> Result<Vec<u8>> {
    let (&first, b) = f.ranges.first_key_value().ok_or("missing flash")?;
    if first % 4 != 0 || b.len() < 8 {
        return Err("missing aligned vectors");
    }
    let reset = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    let pc = reset & !1;
    if reset & 1 == 0
        || pc < first + 8
        || !f
            .ranges
            .iter()
            .any(|(&a, x)| pc >= a && (pc - a) as usize + 2 <= x.len())
    {
        return Err("invalid or unmapped Thumb reset vector");
    }
    let mut buf = Vec::from(*b"\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0");
    for v in [2u16, 40u16] {
        buf.extend(v.to_le_bytes());
    }
    for v in [1, reset, 52, 0, 0x05000000] {
        buf.extend(v.to_le_bytes());
    }
    let n = f.ranges.len();
    for v in [52, 32, n as u16, 0, 0, 0] {
        buf.extend(v.to_le_bytes());
    }
    let mut cursor = 52 + 32 * n;
    for (&address, data) in &f.ranges {
        let sz = data.len() as u32;
        for word in [1, cursor as u32, address, address, sz, sz, 5, 1] {
            buf.extend(word.to_le_bytes());
        }
        cursor += data.len();
    }
    for data in f.ranges.values() {
        buf.extend(data);
    }
    if buf.len() != cursor {
        return Err("ELF length");
    }
    Ok(buf)
}
fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args_os().collect::<Vec<_>>();
    if args.len() != 3 {
        return Err("usage: ihex_cortex_m INPUT.hex OUTPUT.elf".into());
    }
    let mut src = String::new();
    std::fs::File::open(&args[1])?
        .take(MAX_TEXT as u64 + 1)
        .read_to_string(&mut src)?;
    let image = parse(&src)?;
    let view = elf(&image)?;
    let mut f = std::fs::File::create_new(Path::new(&args[2]))?;
    f.write_all(&view)?;
    f.sync_all()?;
    let reset = u32::from_le_bytes(view[24..28].try_into()?);
    println!(
        "ranges={} reset={:#x} declared_start={:?}",
        image.ranges.len(),
        reset,
        image.start
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const B: &str = ":080000000010002009000008B7\n";
    const E: &str = ":00000001FF\n";
    const A: &str = ":020000040800F2\n";
    const C: &str = ":0200080070473F\n";
    const D: &str = ":02001000704737\n";
    #[test]
    fn exact_sparse() {
        let f = parse(&[A, D, B, C, E].concat()).unwrap();
        let e = elf(&f).unwrap();
        assert_eq!(e.len(), 52 + 64 + 12);
        assert_eq!(f.ranges.len(), 2);
        assert_eq!(&e[116..], &[0, 16, 0, 32, 9, 0, 0, 8, 112, 71, 112, 71]);
        assert_eq!(f.ranges[&0x08000010], [112, 71]);
        assert_eq!(&e[24..28], &[9, 0, 0, 8]);
    }
    #[test]
    fn rejected_records() {
        for v in [
            vec![A, B, C],
            vec![A, B, C, E, C],
            vec![A, C, C, E],
            vec![E],
            vec![A, ":02000800704700\n", E],
            vec![A, ":02000800+0473F\n", E],
            vec![A, ":02000800704\n", E],
            vec![A, ":00000002FE\n", E],
            vec![A, C, ":0100090047AF\n", E],
        ] {
            assert!(parse(&v.concat()).is_err());
        }
    }
    #[test]
    fn no_implicit_gap_fill() {
        assert!(elf(&parse(&[A, B, D, E].concat()).unwrap()).is_err());
    }
}

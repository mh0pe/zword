//! MIPS32 O32 procedure-descriptor starts in linked little-endian ELF.
//!
//! A .pdr record has no end address. Its start can complement an unwind
//! header or a symbol table, including in stripped images. These records do
//! not establish non-overlap, an extent or the meaning of the code.
use std::io::{self, Read, Seek, SeekFrom};

fn require(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, why))
    }
}
fn half(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()))
}
fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()))
}
fn block(f: &mut (impl Read + Seek), length: u64, pos: u64, n: u64) -> io::Result<Vec<u8>> {
    require(
        pos <= length && n <= length - pos && n <= 32 * 1024 * 1024,
        "invalid MIPS ELF metadata range",
    )?;
    f.seek(SeekFrom::Start(pos))?;
    let mut data = vec![0; n as usize];
    f.read_exact(&mut data)?;
    Ok(data)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Text {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) offset: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Index {
    pub(crate) code: Vec<Text>,
    pub(crate) starts: Vec<u64>,
}

impl Index {
    fn maps(&self, addr: u64) -> bool {
        let i = self.code.partition_point(|t| t.end <= addr);
        addr.is_multiple_of(4)
            && self
                .code
                .get(i)
                .is_some_and(|t| t.start <= addr && addr + 4 <= t.end)
    }
}

/// Only standardized, non-compressed, linked release 1/2 MIPS32 O32 rows.
/// Limit file reads, reject overlapping projections and validate a complete
/// four-byte instruction slot for each start. Incomplete tables fail as a unit.
pub(crate) fn read(f: &mut (impl Read + Seek), limit: usize) -> io::Result<Index> {
    let len = f.seek(SeekFrom::End(0))?;
    let h = block(f, len, 0, 52)?;
    let flags = word(&h, 36);
    require(
        &h[..7] == b"\x7fELF\x01\x01\x01"
            && matches!(half(&h, 16), 2 | 3)
            && half(&h, 18) == 8
            && word(&h, 20) == 1
            && half(&h, 40) == 52
            && matches!(flags >> 28, 5 | 7)
            && flags & 0x0600_f020 == 0x1000,
        "expected a linked little-endian MIPS32 O32 ELF",
    )?;
    let np = half(&h, 44);
    let ns = half(&h, 48);
    let names = half(&h, 50);
    require(
        (1..=4096).contains(&np)
            && half(&h, 42) == 32
            && (1..0xff00).contains(&ns)
            && half(&h, 46) == 40
            && names < ns
            && names > 0,
        "unsupported MIPS ELF table dimensions",
    )?;
    let ph = block(f, len, word(&h, 28), (np * 32) as u64)?;
    let sh = block(f, len, word(&h, 32), (ns * 40) as u64)?;
    let strings = &sh[40 * names..40 * names + 40];
    require(
        word(strings, 4) == 3 && word(strings, 8) & 0x800 == 0,
        "invalid section string table",
    )?;
    let names = block(f, len, word(strings, 16), word(strings, 20))?;
    let mut index = Index::default();
    let mut pdr = None;
    let mut pdr_index = None;
    for (i, s) in sh.chunks_exact(40).enumerate() {
        let off = word(s, 16);
        let size = word(s, 20);
        let ty = word(s, 4);
        let flags = word(s, 8);
        let name = word(s, 0) as usize;
        if names.get(name..name + 5) == Some(b".pdr\0") {
            require(
                pdr.is_none()
                    && ty == 1
                    && flags == 0
                    && off.is_multiple_of(4)
                    && size.is_multiple_of(32)
                    && size / 32 <= limit.min(1 << 20) as u64
                    && matches!(word(s, 36), 0 | 32),
                "invalid or excessive MIPS .pdr",
            )?;
            pdr = Some((off, size));
            pdr_index = Some(i as u64);
        }
        if size == 0 || flags & 6 != 6 {
            continue;
        }
        let start = word(s, 12);
        let end = start + size;
        require(
            ty == 1
                && flags & 0x801 == 0
                && off + size <= len
                && end <= 1 << 32
                && start.is_multiple_of(4)
                && off.is_multiple_of(4)
                && size.is_multiple_of(4),
            "invalid MIPS code section",
        )?;
        index.code.push(Text {
            start,
            end,
            offset: off,
        });
    }
    index.code.sort_by_key(|s| s.start);
    require(
        index.code.windows(2).all(|w| w[0].end <= w[1].start),
        "ambiguous section mapping",
    )?;
    let mut loads = Vec::new();
    for p in ph.chunks_exact(32).filter(|p| word(p, 0) == 1) {
        let off = word(p, 4);
        let va = word(p, 8);
        let disk = word(p, 16);
        let mem = word(p, 20);
        require(
            disk <= mem && off + disk <= len && va + mem <= 1 << 32,
            "invalid MIPS LOAD",
        )?;
        loads.push((va, va + mem, off, disk, word(p, 24)));
    }
    loads.sort_unstable();
    require(
        loads.windows(2).all(|w| w[0].1 <= w[1].0),
        "ambiguous LOAD mapping",
    )?;
    for x in &index.code {
        let i = loads.partition_point(|p| p.1 <= x.start);
        require(
            loads.get(i).is_some_and(|&(va, _, off, disk, flags)| {
                x.start >= va
                    && x.end <= va + disk
                    && x.offset == off + x.start - va
                    && flags & 3 == 1
            }),
            "MIPS code lacks a matching read-only executable LOAD",
        )?;
    }
    let Some((off, size)) = pdr else {
        return Ok(index);
    };
    require(
        !sh.chunks_exact(40).any(|s| {
            matches!(word(s, 4), 4 | 9) && Some(word(s, 28)) == pdr_index && word(s, 20) != 0
        }),
        "unresolved relocation on MIPS .pdr",
    )?;
    require(
        !loads
            .iter()
            .any(|&(_, _, a, n, _)| a < off + size && off < a + n),
        "MIPS .pdr overlaps a load segment",
    )?;
    let rows = block(f, len, off, size)?;
    for row in rows.chunks_exact(32) {
        let address = word(row, 0);
        // Status of the saved registers is not inferred from a descriptor.
        require(
            index.maps(address) && matches!(word(row, 24), 29 | 30) && word(row, 28) == 31,
            "unsupported MIPS .pdr record",
        )?;
        index.starts.push(address);
    }
    index.starts.sort_unstable();
    index.starts.dedup();
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    fn put(f: &mut [u8], o: usize, v: u32) {
        f[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn minimal() -> Vec<u8> {
        let mut f = vec![0; 512];
        f[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        for (o, v) in [
            (16, (8 << 16) | 2),
            (20, 1),
            (28, 52),
            (32, 96),
            (36, 0x7000_1405),
            (40, (32 << 16) | 52),
            (44, (40 << 16) | 1),
            (48, (3 << 16) | 4),
            (52, 1),
            (56, 256),
            (60, 0x1000),
            (68, 16),
            (72, 16),
            (76, 5),
            (136, 1),
            (140, 1),
            (144, 6),
            (148, 0x1000),
            (152, 256),
            (156, 16),
            (176, 7),
            (180, 1),
            (192, 288),
            (196, 96),
            (220, 3),
            (232, 400),
            (236, 12),
        ] {
            put(&mut f, o, v);
        }
        f[400..412].copy_from_slice(b"\0.text\0.pdr\0");
        for (i, start) in [0x100c, 0x1000, 0x100c].into_iter().enumerate() {
            let base = 288 + i * 32;
            put(&mut f, base, start);
            put(&mut f, base + 24, 29);
            put(&mut f, base + 28, 31);
        }
        f
    }
    #[test]
    fn pdr_retains_distinct_starts_only() {
        let index = read(&mut Cursor::new(minimal()), 3).unwrap();
        assert_eq!(index.starts, [0x1000, 0x100c]);
        assert_eq!(
            index.code,
            [Text {
                start: 0x1000,
                end: 0x1010,
                offset: 256
            }]
        );
        let mut image = minimal();
        put(&mut image, 176, 0);
        assert!(read(&mut Cursor::new(image), 3).unwrap().starts.is_empty());
    }
    #[test]
    fn pdr_rejects_bad_headers_and_records() {
        for (offset, value) in [
            (16, (8 << 16) | 1),
            (36, 0x7400_1000),
            (36, 0x7200_1000),
            (36, 0x9000_1000),
            (36, 0x7000_0020),
            (32, 0xffff_fff0),
            (56, 252),
            (68, 15),
            (72, 8),
            (76, 4),
            (76, 7),
            (144, 7),
            (152, 260),
            (184, 0x800),
            (196, 94),
            (192, 480),
            (192, 256),
            (288, 0x1002),
            (320, 0x1010),
            (352, 0x0ffc),
            (312, 0),
            (316, 9),
        ] {
            let mut data = minimal();
            put(&mut data, offset, value);
            assert!(
                read(&mut Cursor::new(data), 3).is_err(),
                "{offset}: {value}"
            );
        }
        assert!(read(&mut Cursor::new(minimal()), 2).is_err());
    }
    #[test]
    fn pdr_rejects_every_truncation() {
        let data = minimal();
        for len in 0..412 {
            assert!(read(&mut Cursor::new(&data[..len]), 3).is_err());
        }
    }
}

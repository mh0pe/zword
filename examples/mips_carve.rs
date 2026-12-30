//! Offline MIPS32 O32 metadata coverage. Run this from the Zword repository
//! with 'rustc --edition 2024 -O examples/mips_carve.rs -o /tmp/mips-carve'.
//! The input is data only. Writes a TSV of declared starts and word coverage.
//! Decoding a word does not prove that execution reaches it.
#[allow(dead_code)]
#[path = "../src/mips64/decode.rs"]
mod decode;
#[path = "../src/image/mips_pdr.rs"]
mod pdr;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};

fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let name = args.next().expect("ELF path required");
    assert!(args.next().is_none());
    let mut f = std::fs::File::open(name)?;
    let index = pdr::read(&mut f, 1 << 20)?;
    let mut out = BufWriter::new(io::stdout().lock());
    for address in &index.starts {
        writeln!(out, "start\t{address:x}")?;
    }
    for span in &index.code {
        f.seek(SeekFrom::Start(span.offset))?;
        let mut pc = span.start;
        let mut window = [0u8; 65536];
        let mut good = 0usize;
        while pc < span.end {
            let n = (span.end - pc).min(window.len() as u64) as usize;
            f.read_exact(&mut window[..n])?;
            for b in window[..n].chunks_exact(4) {
                let word = u32::from_le_bytes(b.try_into().unwrap());
                if decode::decode(word, pc, false).is_some() {
                    good += 1;
                } else {
                    writeln!(out, "unknown\t{pc:x}")?;
                }
                pc += 4;
            }
        }
        writeln!(
            out,
            "code\t{:x}\t{:x}\t{:x}\t{}",
            span.start, span.end, span.offset, good
        )?;
    }
    out.flush()
}

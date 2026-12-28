// Standalone control linked to the flate2 crate used by the release build.
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use std::io::{BufReader, Read};
use std::time::Instant;

fn encode(c: &mut Compress, input: &[u8], out: &mut Vec<u8>) {
    c.reset();
    out.clear();
    loop {
        out.reserve_exact(input.len() / 4 + 256);
        let start = c.total_in() as usize;
        let status = c
            .compress_vec(&input[start..], out, FlushCompress::Finish)
            .unwrap();
        if out.len() >= input.len() {
            out.clear();
            out.extend_from_slice(input);
            return;
        }
        if status == Status::StreamEnd {
            assert_eq!(c.total_in() as usize, input.len());
            return;
        }
        assert!(c.total_in() as usize > start || out.len() == out.capacity());
    }
}

fn decode(d: &mut Decompress, bytes: &[u8], raw: &mut [u8]) {
    if bytes.len() == raw.len() {
        raw.copy_from_slice(bytes);
        return;
    }
    d.reset(false);
    let status = d.decompress(bytes, raw, FlushDecompress::Finish).unwrap();
    assert_eq!(status, Status::StreamEnd);
    assert_eq!(d.total_in() as usize, bytes.len());
    assert_eq!(d.total_out() as usize, raw.len());
}

fn main() {
    let file = std::env::args_os().nth(1).unwrap();
    let mut r = BufReader::new(std::fs::File::open(file).unwrap());
    let mut entries = Vec::new();
    let mut total = 0_u64;
    let mut max = 0;
    loop {
        let mut n = [0; 4];
        r.read_exact(&mut n).unwrap();
        let n = u32::from_le_bytes(n) as usize;
        if n == 0 {
            break;
        }
        total += n as u64;
        assert!(n <= 16 << 20 && total <= 1 << 30 && entries.len() < 100_000);
        max = max.max(n);
        let mut data = vec![0; n];
        r.read_exact(&mut data).unwrap();
        entries.push((data, Vec::with_capacity(n)));
    }
    assert!(!entries.is_empty() && r.read(&mut [0]).unwrap() == 0);
    let mut enc = Compress::new(Compression::new(2), false);
    let mut dec = Decompress::new(false);
    let mut buf = vec![0; max];
    for round in 0..=6 {
        let start = Instant::now();
        for (raw, stored) in &mut entries {
            encode(&mut enc, raw, stored);
        }
        let t1 = start.elapsed().as_nanos();
        let start = Instant::now();
        for (raw, stored) in &entries {
            decode(&mut dec, stored, &mut buf[..raw.len()]);
            std::hint::black_box(&buf[..raw.len()]);
        }
        let t2 = start.elapsed().as_nanos();
        let mut size = 0_u64;
        for (raw, stored) in &entries {
            size += stored.len() as u64;
            decode(&mut dec, stored, &mut buf[..raw.len()]);
            assert_eq!(raw.as_slice(), &buf[..raw.len()]);
        }
        if round != 0 {
            println!(
                "{round},zlib_rs2,{},{total},{size},{t1},{t2}",
                entries.len()
            );
        }
    }
}

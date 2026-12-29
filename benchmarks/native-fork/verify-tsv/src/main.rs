//! One-pass fingerprint of a Zword TSV. No reference file is needed.
//! The exact reference format is compare_native.export_digest plus bytes_sha256.
#![forbid(unsafe_code)]
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::process::ExitCode;

#[derive(Debug)]
enum Error {
    Io(io::Error),
    // The caller reruns the Python validator for these inputs. This includes
    // malformed data as well as legal spellings outside Zword's native format.
    ReferenceParser,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn string(value: &str, dst: &mut String) {
    dst.push('"');
    if value
        .as_bytes()
        .iter()
        .all(|&b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
    {
        dst.push_str(value);
    } else {
        // Python's default ensure_ascii escapes each UTF-16 surrogate separately.
        for c in value.encode_utf16() {
            match c {
                8 => dst.push_str("\\b"),
                9 => dst.push_str("\\t"),
                10 => dst.push_str("\\n"),
                12 => dst.push_str("\\f"),
                13 => dst.push_str("\\r"),
                34 => dst.push_str("\\\""),
                92 => dst.push_str("\\\\"),
                32..=126 => dst.push(char::from(c as u8)),
                _ => write!(dst, "\\u{c:04x}").expect("string write"),
            }
        }
    }
    dst.push('"');
}

fn canonical(value: &Value, dst: &mut String) -> Result<(), Error> {
    match value {
        Value::Null => dst.push_str("null"),
        Value::Bool(b) => dst.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            // Python has arbitrary precision integers and different float formatting.
            if !(n.is_u64() || n.is_i64()) {
                return Err(Error::ReferenceParser);
            }
            write!(dst, "{n}").expect("string write");
        }
        Value::String(s) => string(s, dst),
        Value::Array(items) => {
            dst.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    dst.push_str(", ");
                }
                canonical(item, dst)?;
            }
            dst.push(']');
        }
        Value::Object(items) => {
            // Standalone serde_json uses a BTreeMap, which orders UTF-8 keys
            // in Unicode scalar order, matching json.dumps(sort_keys=True).
            dst.push('{');
            for (i, (key, item)) in items.iter().enumerate() {
                if i > 0 {
                    dst.push_str(", ");
                }
                string(key, dst);
                dst.push_str(": ");
                canonical(item, dst)?;
            }
            dst.push('}');
        }
    }
    Ok(())
}

fn field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

// Keep each SHA-256 stream ordered. A batch is read once and shared with
// two workers. Queues put a fixed bound on lookahead even for huge files.
#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    // Four exclusive ends: address, status, text, and metadata.
    rows: Vec<[usize; 4]>,
}
impl Batch {
    fn read(file: &mut impl BufRead) -> Result<Self, Error> {
        let mut batch = Self::default();
        let bytes = &mut batch.bytes;
        while bytes.len() < 512 * 1024 {
            let start = bytes.len();
            if file.read_until(b'\n', bytes)? == 0 {
                break;
            }
            let end = bytes.len() - usize::from(bytes.last() == Some(&b'\n'));
            let mut tabs = memchr::memchr_iter(b'\t', &bytes[start..end]);
            let mut next = || tabs.next().map(|i| start + i).ok_or(Error::ReferenceParser);
            batch.rows.push([next()?, next()?, next()?, end]);
        }
        Ok(batch)
    }
}

type Batches = std::sync::mpsc::Receiver<std::sync::Arc<Batch>>;

fn semantic_digest(input: Batches) -> Result<Sha256, Error> {
    let mut semantic = Sha256::new();
    let mut content = Vec::new();
    for batch in input {
        let mut start = 0;
        for &[a, b, c, end] in &batch.rows {
            let addr = &batch.bytes[start..a];
            let status = &batch.bytes[a + 1..b];
            let text = &batch.bytes[b + 1..c];
            content.clear();
            STANDARD
                .decode_vec(text, &mut content)
                .map_err(|_| Error::ReferenceParser)?;
            std::str::from_utf8(&content).map_err(|_| Error::ReferenceParser)?;
            field(&mut semantic, addr);
            field(&mut semantic, status);
            field(&mut semantic, &content);
            start = end + 1;
        }
    }
    Ok(semantic)
}

fn metadata_digests(input: Batches) -> Result<(Sha256, Sha256), Error> {
    let mut pins = Sha256::new();
    let mut details = Sha256::new();
    let mut canonical_row = String::new();
    for batch in input {
        for &[_, _, c, end] in &batch.rows {
            let metadata = &batch.bytes[c + 1..end];
            field(&mut pins, metadata);
            let mut parsed: Value =
                serde_json::from_slice(metadata).map_err(|_| Error::ReferenceParser)?;
            let map = parsed.as_object_mut().ok_or(Error::ReferenceParser)?;
            map.remove("graph_artifact_id");
            map.remove("decompilation_artifact_id");
            if let Some(Value::Object(text)) = map.get_mut("text") {
                text.remove("decompilation_artifact_id");
            }
            canonical_row.clear();
            canonical(&parsed, &mut canonical_row)?;
            canonical_row.push('\n');
            details.update(canonical_row.as_bytes());
        }
    }
    Ok((pins, details))
}

fn scan(mut file: impl BufRead) -> Result<Value, Error> {
    let mut raw = Sha256::new();
    let mut counts = BTreeMap::<&str, u64>::new();
    let mut rows = 0u64;
    let (semantic, (pins, details)) = std::thread::scope(|scope| -> Result<_, Error> {
        let (text_tx, text_rx) = std::sync::mpsc::sync_channel(2);
        let (meta_tx, meta_rx) = std::sync::mpsc::sync_channel(2);
        let text = scope.spawn(move || semantic_digest(text_rx));
        let meta = scope.spawn(move || metadata_digests(meta_rx));
        loop {
            let batch = std::sync::Arc::new(Batch::read(&mut file)?);
            if batch.rows.is_empty() {
                break;
            }
            let mut start = 0;
            for &[a, b, _, end] in &batch.rows {
                let addr = &batch.bytes[start..a];
                let digits = addr.strip_prefix(b"0x").unwrap_or(addr);
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
                    return Err(Error::ReferenceParser);
                }
                let key = match &batch.bytes[a + 1..b] {
                    b"complete" => "complete",
                    b"partial" => "partial",
                    _ => return Err(Error::ReferenceParser),
                };
                *counts.entry(key).or_default() += 1;
                rows += 1;
                start = end + 1;
            }
            text_tx
                .send(batch.clone())
                .map_err(|_| Error::ReferenceParser)?;
            meta_tx
                .send(batch.clone())
                .map_err(|_| Error::ReferenceParser)?;
            raw.update(&batch.bytes);
        }
        drop((text_tx, meta_tx));
        Ok((
            text.join().expect("text worker")?,
            meta.join().expect("metadata worker")?,
        ))
    })?;
    if rows == 0 {
        return Err(Error::ReferenceParser);
    }
    Ok(json!({
        "rows": rows,
        "counts": counts,
        "semantic": format!("{:x}", semantic.finalize()),
        "pins_and_metadata": format!("{:x}", pins.finalize()),
        "details": format!("{:x}", details.finalize()),
        "bytes_sha256": format!("{:x}", raw.finalize())
    }))
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        eprintln!("usage: zword-verify-tsv FILE");
        return ExitCode::FAILURE;
    };
    match File::open(path)
        .map_err(Error::Io)
        .and_then(|file| scan(BufReader::with_capacity(256 * 1024, file)))
    {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(Error::ReferenceParser) => {
            eprintln!("TSV requires full Python validation");
            ExitCode::from(2)
        }
        Err(Error::Io(e)) => {
            eprintln!("TSV read failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_fingerprints_across_batches() {
        let pad = "a".repeat(840_000);
        let metadata = r#"{"text":{"decompilation_artifact_id":"drop","a":42},"graph_artifact_id":"omit","decompilation_artifact_id":"also omit"}"#;
        let a = format!("0x123\tcomplete\t{}\t{metadata}\n", STANDARD.encode(&pad));
        let b = "ABC\tpartial\tYg==\t{\t\"z\":2}";
        let input = format!("{a}{a}{b}");
        let mut semantic = Sha256::new();
        let mut pins = Sha256::new();
        for _ in 0..2 {
            field(&mut semantic, b"0x123");
            field(&mut semantic, b"complete");
            field(&mut semantic, pad.as_bytes());
            field(&mut pins, metadata.as_bytes());
        }
        field(&mut semantic, b"ABC");
        field(&mut semantic, b"partial");
        field(&mut semantic, b"b");
        field(&mut pins, b"{\t\"z\":2}");
        let details = b"{\"text\": {\"a\": 42}}\n{\"text\": {\"a\": 42}}\n{\"z\": 2}\n";
        let actual = scan(BufReader::with_capacity(97, input.as_bytes())).unwrap();
        assert_eq!(
            actual,
            json!({
                "rows": 3, "counts": {"partial":1,"complete":2},
                "bytes_sha256":format!("{:x}",Sha256::digest(input.as_bytes())),
                "semantic":format!("{:x}",semantic.finalize()),
                "pins_and_metadata":format!("{:x}",pins.finalize()),
                "details":format!("{:x}",Sha256::digest(details)),
            })
        );
    }

    #[test]
    fn rejects_invalid_fields_and_requests_fallback() {
        for row in [
            "",
            "1\tcomplete\tYQ==",
            "0x\tcomplete\tYQ==\t{}",
            "1\tfailed\tYQ==\t{}",
            "1\tcomplete\t!\t{}",
            "1\tcomplete\t/w==\t{}",
            "1\tpartial\tYQ==\t[]",
            "1\tpartial\tYQ==\t{\"float\":1.5}",
            "1\tpartial\tYQ==\tbroken",
        ] {
            assert!(
                matches!(scan(row.as_bytes()), Err(Error::ReferenceParser)),
                "{row}"
            );
        }
    }

    #[test]
    fn worker_rejection_cancels_bounded_queue() {
        let huge = "A".repeat(540_000);
        let rows = format!("1\tcomplete\t{huge}\t{{}}\n").repeat(6);
        for bad in ["1\tcomplete\t!\t{}\n", "1\tcomplete\tYQ==\t[]\n"] {
            let data = format!("{bad}{rows}");
            assert!(matches!(scan(data.as_bytes()), Err(Error::ReferenceParser)));
        }
    }
}

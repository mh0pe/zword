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

fn scan(mut file: impl BufRead) -> Result<Value, Error> {
    let mut raw = Sha256::new();
    let mut semantic = Sha256::new();
    let mut pins = Sha256::new();
    let mut details = Sha256::new();
    let mut line = Vec::new();
    let mut canonical_row = String::new();
    let mut counts = BTreeMap::<String, u64>::new();
    let mut rows = 0u64;
    loop {
        line.clear();
        if file.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        raw.update(&line);
        let row = line.strip_suffix(b"\n").unwrap_or(&line);
        let mut fields = row.splitn(4, |&b| b == b'\t');
        let addr = fields.next().ok_or(Error::ReferenceParser)?;
        let status = fields.next().ok_or(Error::ReferenceParser)?;
        let text = fields.next().ok_or(Error::ReferenceParser)?;
        let metadata = fields.next().ok_or(Error::ReferenceParser)?;
        let digits = addr.strip_prefix(b"0x").unwrap_or(addr);
        if digits.is_empty()
            || !digits.iter().all(u8::is_ascii_hexdigit)
            || !matches!(status, b"complete" | b"partial")
        {
            return Err(Error::ReferenceParser);
        }
        let content = STANDARD.decode(text).map_err(|_| Error::ReferenceParser)?;
        std::str::from_utf8(&content).map_err(|_| Error::ReferenceParser)?;
        field(&mut semantic, addr);
        field(&mut semantic, status);
        field(&mut semantic, &content);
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
        let key = std::str::from_utf8(status).map_err(|_| Error::ReferenceParser)?;
        *counts.entry(key.to_owned()).or_default() += 1;
        rows += 1;
    }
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

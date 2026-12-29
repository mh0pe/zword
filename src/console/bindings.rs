//! Runtime observations extend the dispatch set, never a static proof.
//! The replayer may have seen only one of many valid targets.
use super::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;
pub type Bindings = BTreeMap<u32, Vec<u32>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    site: u32,
    target: u32,
    kind: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    platform: String,
    sha256: String,
    edges: Vec<Record>,
}

fn executable(image: &Image, arch: Target, bytes: &[u8], raw: bool) -> Res<Vec<(u32, usize)>> {
    if raw || arch == Target::Xbox {
        return Ok(image.sections.iter().map(|(a, b)| (*a, b.len())).collect());
    }
    let mut ranges = Vec::new();
    if arch == Target::Power {
        // DOL loading checks the header and validates all seven text sections.
        power::dol(bytes)?;
        let word = |i| u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap());
        for i in (0..28).step_by(4) {
            ranges.push((word(0x48 + i), word(0x90 + i) as usize));
        }
    } else {
        // The validated EE ELF may also contain non-executable data.
        let h = |i| u16::from_le_bytes(bytes[i..i + 2].try_into().unwrap()) as usize;
        let w = |i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        for j in 0..h(44) {
            let p = w(28) as usize + h(42) * j;
            if w(p) == 1 && w(p + 24) & 1 != 0 {
                ranges.push((w(p + 8), w(p + 16) as usize))
            }
        }
    }
    Ok(ranges)
}
pub fn read_bindings(
    path: &Path,
    platform: &str,
    arch: Target,
    image: &Image,
    bytes: &[u8],
    raw: bool,
) -> Res<Bindings> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    use std::io::Read;
    let mut buf = Vec::new();
    file.take(8_388_609)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > 8_388_608 {
        return Err("bindings exceed 8 MiB".into());
    }
    let manifest: Manifest =
        serde_json::from_slice(&buf).map_err(|e| format!("invalid bindings: {e}"))?;
    if manifest.version != 1
        || manifest.platform != platform
        || manifest.sha256 != format!("{:x}", Sha256::digest(bytes))
    {
        return Err("binding version, platform or image digest mismatch".into());
    }
    if manifest.edges.len() > 65536 {
        return Err("too many bindings".into());
    }
    let ranges = executable(image, arch, bytes, raw)?;
    let decoded = |pc: u32| -> Res<Step> {
        let ins = arch.lift(image, pc)?;
        if !ranges
            .iter()
            .any(|&(lo, n)| pc >= lo && (pc - lo) as u64 + ins.len as u64 <= n as u64)
        {
            return Err(format!("binding address outside executable bytes: {pc:#x}"));
        }
        Ok(ins)
    };
    let mut selected = BTreeMap::<u32, BTreeSet<u32>>::new();
    for e in manifest.edges {
        match (decoded(e.site)?.flow, e.kind.as_str()) {
            (Flow::IndirectCall(_), "call") | (Flow::Indirect(_), "jump") => {}
            _ => {
                return Err(format!(
                    "not the declared indirect transfer at {:#x}",
                    e.site
                ));
            }
        }
        if e.target == 0 {
            return Err("null callback address".into());
        }
        decoded(e.target)?;
        selected.entry(e.site).or_default().insert(e.target);
    }
    Ok(selected
        .into_iter()
        .map(|(a, v)| (a, v.into_iter().collect()))
        .collect())
}

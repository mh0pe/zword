//! Content identities and the accelerated bulk implementation.
//!
//! Existing untagged Zword digests are implicitly SHA-256 v1. A backend
//! change must never change a byte of the digest, its input, or its spelling.
//! A new algorithm would require an explicit discriminator on disk and a
//! reader for old artifacts. The CPU and backend are diagnostic metadata only.
use std::io;

#[cfg(all(
    feature = "native-sha256",
    all(
        target_endian = "little",
        any(
            all(
                any(target_arch = "x86_64", target_arch = "aarch64"),
                any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows",
                    target_os = "android",
                    target_os = "ios"
                )
            ),
            all(target_arch = "arm", any(target_os = "linux", target_os = "android"))
        )
    )
))]
mod backend {
    use ring::digest::{Context, SHA256};
    pub(super) const NAME: &str = "ring";
    pub(super) type State = Context;
    #[inline]
    pub(super) fn new() -> State {
        Context::new(&SHA256)
    }
    #[inline]
    pub(super) fn update(state: &mut State, input: &[u8]) {
        state.update(input)
    }
    #[inline]
    pub(super) fn finish(state: State) -> [u8; 32] {
        state
            .finish()
            .as_ref()
            .try_into()
            .expect("SHA-256 has a 32-byte output")
    }
}

#[cfg(not(all(
    feature = "native-sha256",
    all(
        target_endian = "little",
        any(
            all(
                any(target_arch = "x86_64", target_arch = "aarch64"),
                any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows",
                    target_os = "android",
                    target_os = "ios"
                )
            ),
            all(target_arch = "arm", any(target_os = "linux", target_os = "android"))
        )
    )
)))]
mod backend {
    use sha2_fast::Digest;
    pub(super) const NAME: &str = "rustcrypto";
    pub(super) type State = sha2_fast::Sha256;
    #[inline]
    pub(super) fn new() -> State {
        State::new()
    }
    #[inline]
    pub(super) fn update(state: &mut State, input: &[u8]) {
        state.update(input)
    }
    #[inline]
    pub(super) fn finish(state: State) -> [u8; 32] {
        state.finalize().into()
    }
}

fn sha_instructions() -> Option<bool> {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        Some(std::is_x86_feature_detected!("sha"))
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(std::arch::is_aarch64_feature_detected!("sha2"))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    {
        None
    }
}

/// Invalid values fail closed to the older writer. A typo must never
/// trigger a storage upgrade. Read the choice once per batch writer.
pub(crate) fn write_blake3_sections() -> bool {
    cfg!(feature = "blake3-sections")
        && std::env::var_os("ZWORD_BATCH_FORMAT").is_none_or(|value| value == "04")
}

/// Stable content identifier scheme. This version is independent of the
/// package version and the framing version of a pack.
pub const SCHEME_VERSION: u32 = 1;

/// Describe the writer and the accepted batch formats without opening a store.
/// A batch section checksum is independent of a manifest's artifact ID.
pub fn info() -> serde_json::Value {
    info_with_writer(write_blake3_sections())
}

pub(crate) fn info_with_writer(blake3: bool) -> serde_json::Value {
    serde_json::json!({
        "algorithm": "sha256",
        "scheme_version": SCHEME_VERSION,
        "digest_bytes": 32,
        "untagged_scheme": "sha256-v1",
        "sweep_backend": backend::NAME,
        "analyzer_version": crate::ANALYZER_VERSION,
        "batch_sections": if blake3 {
            serde_json::json!({
                "algorithm": "blake3-256",
                "write_format": "ZWDBAT04",
                "read_formats": ["ZWDBAT02", "ZWDBAT03", "ZWDBAT04"],
                "breaking_format": true,
            })
        } else {
            serde_json::json!({
                "algorithm": "sha256",
                "write_format": "ZWDBAT03",
                "read_formats": if cfg!(feature = "blake3-sections") {
                    &["ZWDBAT02", "ZWDBAT03", "ZWDBAT04"][..]
                } else {
                    &["ZWDBAT02", "ZWDBAT03"][..]
                },
                "breaking_format": false,
            })
        },
        "cpu_sha256_instructions": sha_instructions(),
        "architecture": std::env::consts::ARCH,
    })
}

#[derive(Clone)]
pub(crate) struct Sha256(backend::State);

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Compare an already computed public artifact ID without allocating its
    /// String form. Preserve the canonical lowercase spelling and all 32 bytes.
    pub(crate) fn matches_hex(digest: &[u8; 32], expected: &str) -> bool {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = [0u8; 64];
        for (pair, byte) in encoded.chunks_exact_mut(2).zip(digest) {
            pair[0] = DIGITS[usize::from(byte >> 4)];
            pair[1] = DIGITS[usize::from(byte & 15)];
        }
        encoded == expected.as_bytes()
    }

    #[inline]
    pub(crate) fn new() -> Self {
        Self(backend::new())
    }

    #[inline]
    pub(crate) fn update(&mut self, input: impl AsRef<[u8]>) {
        let input = input.as_ref();
        let _hash = (input.len() >= 64).then(|| crate::wall::enter(crate::wall::Stage::Sha256));
        backend::update(&mut self.0, input);
    }

    #[inline]
    pub(crate) fn finalize(self) -> [u8; 32] {
        let _timing = crate::wall::enter(crate::wall::Stage::Sha256);
        backend::finish(self.0)
    }

    #[inline]
    pub(crate) fn digest(bytes: impl AsRef<[u8]>) -> [u8; 32] {
        let mut state = Self::new();
        state.update(bytes);
        state.finalize()
    }
}

impl io::Write for Sha256 {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_digest_match_keeps_canonical_hex() {
        let d = super::Sha256::digest(b"abc");
        let expected = crate::analysis::hex(&d);
        assert!(super::Sha256::matches_hex(&d, &expected));
        assert!(!super::Sha256::matches_hex(&d, &expected.to_uppercase()));
        assert!(!super::Sha256::matches_hex(&d, &expected[..63]));
        for i in 0..32 {
            let mut other = d;
            other[i] ^= 1;
            assert!(!super::Sha256::matches_hex(&other, &expected));
        }
    }

    #[test]
    fn known_answers_and_scheme() {
        assert_eq!(SCHEME_VERSION, 1);
        assert_eq!(info()["untagged_scheme"], "sha256-v1");
        assert_eq!(
            crate::analysis::hex(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            crate::analysis::hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn legacy_one_shot_stream_clone_and_writer_agree() -> io::Result<()> {
        use sha2::Digest;
        let data: Vec<_> = (0..=131072).map(|n| (n % 251) as u8).collect();
        for len in [
            0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 2047, 2048, 2049, 4095, 4096, 16384, 65535,
            65536, 65537, 131073,
        ] {
            let bytes = &data[..len];
            let expected: [u8; 32] = sha2::Sha256::digest(bytes).into();
            assert_eq!(Sha256::digest(bytes), expected);
            let (first, second) = bytes.split_at(len / 3);
            let mut stream = Sha256::new();
            stream.update(first);
            let mut other = stream.clone();
            for chunk in second.chunks(127) {
                stream.update(chunk);
            }
            io::copy(&mut &*second, &mut other)?;
            assert_eq!(stream.finalize(), expected);
            assert_eq!(other.finalize(), expected);
        }
        Ok(())
    }
}

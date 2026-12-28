//! Content identities and the accelerated bulk implementation.
//!
//! Existing untagged Zword digests are implicitly SHA-256 v1. A backend
//! change must never change a byte of the digest, its input, or its spelling.
//! A new algorithm would require an explicit discriminator on disk and a
//! reader for old artifacts. The CPU and backend are diagnostic metadata only.
use std::io;

use sha2_fast::{Digest, Sha256 as Portable};

/// Keep small manifest fields on the allocation-free RustCrypto path.
const BULK_BYTES: usize = 2048;

#[cfg(all(
    feature = "openssl-sha256",
    target_os = "linux",
    target_arch = "x86_64"
))]
fn use_evp() -> bool {
    !std::is_x86_feature_detected!("sha")
        && std::is_x86_feature_detected!("avx2")
        && std::is_x86_feature_detected!("bmi1")
        && std::is_x86_feature_detected!("bmi2")
}

#[cfg(not(all(
    feature = "openssl-sha256",
    target_os = "linux",
    target_arch = "x86_64"
)))]
fn use_evp() -> bool {
    false
}

/// Stable content identifier scheme. This version is independent of the
/// package version and the framing version of a pack.
pub const SCHEME_VERSION: u32 = 1;

/// Describe the sweep digest implementation without inspecting a store.
pub fn info() -> serde_json::Value {
    serde_json::json!({
        "algorithm": "sha256",
        "scheme_version": SCHEME_VERSION,
        "digest_bytes": 32,
        "untagged_scheme": "sha256-v1",
        "sweep_backend": if use_evp() { "openssl-evp" } else { "rustcrypto" },
        "evp_min_bytes": use_evp().then_some(BULK_BYTES),
        "streaming_backend": "rustcrypto",
        "architecture": std::env::consts::ARCH,
    })
}

#[derive(Clone)]
pub(crate) struct Sha256(Portable);

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    #[inline]
    pub(crate) fn new() -> Self {
        Self(Portable::new())
    }

    #[inline]
    pub(crate) fn update(&mut self, input: impl AsRef<[u8]>) {
        self.0.update(input);
    }

    #[inline]
    pub(crate) fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    #[inline]
    pub(crate) fn digest(bytes: impl AsRef<[u8]>) -> [u8; 32] {
        let bytes = bytes.as_ref();
        // A provider error can be retried with RustCrypto for a whole
        // immutable slice. Streaming callers never buffer or replay input.
        #[cfg(all(
            feature = "openssl-sha256",
            target_os = "linux",
            target_arch = "x86_64"
        ))]
        if bytes.len() >= BULK_BYTES
            && use_evp()
            && let Ok(digest) = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), bytes)
            && let Ok(value) = digest.as_ref().try_into()
        {
            return value;
        }
        Portable::digest(bytes).into()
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

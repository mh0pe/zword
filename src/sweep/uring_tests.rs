use super::*;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::atomic::{AtomicU64, Ordering};

// Keep a private descriptor with no directory entry to clean up on panic.
fn scratch_file() -> File {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = format!(
        "zword-uring-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let path = std::env::temp_dir().join(name);
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    std::fs::remove_file(path).unwrap();
    file
}

fn assert_contents(file: &File, expected: &[u8]) {
    assert_eq!(file.metadata().unwrap().len(), expected.len() as u64);
    let mut actual = vec![0; expected.len()];
    file.read_exact_at(&mut actual, 0).unwrap();
    let mismatch = actual.iter().zip(expected).position(|(a, b)| a != b);
    assert_eq!(mismatch, None, "first mismatching byte");
}

#[test]
fn completions_in_mixed_order_preserve_each_range() {
    let file = scratch_file();
    file.write_all_at(b"<............>", 0).unwrap();
    // Emulate the bytes already completed by the kernel, including a
    // short middle request whose completion arrives after the fallback.
    file.write_all_at(b"ijkl", 9).unwrap();
    file.write_all_at(b"ef", 5).unwrap();
    assert!(finish_range(&file, 9, b"ijkl", 4, false).unwrap());
    assert!(!finish_range(&file, 1, b"abcd", -libc::EOPNOTSUPP, false).unwrap());
    assert!(finish_range(&file, 5, b"efgh", 2, true).unwrap());
    assert_contents(&file, b"<abcdefghijkl>");
}

#[test]
fn short_completions_only_write_the_missing_suffix() {
    let data = b"abcdef";
    let file = scratch_file();
    for required in [false, true] {
        for written in 1..=data.len() {
            // Different bytes in the completed prefix expose a redundant
            // rewrite, even if it would have had the right final length.
            let mut expected = *b"[!!!!!!]";
            file.write_all_at(&expected, 0).unwrap();
            expected[1 + written..1 + data.len()].copy_from_slice(&data[written..]);
            assert!(finish_range(&file, 1, data, written as i32, required).unwrap());
            assert_contents(&file, &expected);
        }
    }
}

#[test]
fn unsupported_completions_fall_back_only_when_optional() {
    let file = scratch_file();
    for errno in [libc::EOPNOTSUPP, libc::ENOSYS, libc::EPERM, libc::EINVAL] {
        file.write_all_at(b"[...]", 0).unwrap();
        assert!(finish_range(&file, 1, b"abc", -errno, true).is_err());
        assert_contents(&file, b"[...]");
        assert!(!finish_range(&file, 1, b"abc", -errno, false).unwrap());
        assert_contents(&file, b"[abc]");
    }
}

#[test]
fn invalid_and_failed_completions_never_fall_back() {
    let file = scratch_file();
    file.write_all_at(b"[...]", 0).unwrap();
    for required in [false, true] {
        let failure = |result| finish_range(&file, 1, b"abc", result, required).unwrap_err();
        assert_eq!(failure(0).kind(), io::ErrorKind::WriteZero);
        assert_eq!(failure(4).kind(), io::ErrorKind::InvalidData);
        for errno in [libc::ENOSPC, libc::EIO] {
            assert_eq!(failure(-errno).raw_os_error(), Some(errno));
        }
        assert_contents(&file, b"[...]");
    }
}

fn check_live_writer(mode: Mode) {
    let bytes: Vec<u8> = (0..3 * 1024 * 1024 + 73_usize)
        .map(|at| (at ^ (at >> 8) ^ (at >> 16)) as u8)
        .collect();
    let split = 1024 * 1024 + 17;
    let file = scratch_file();
    let observer = file.try_clone().unwrap();
    let mut writer = Writer::new(file, mode).unwrap();
    writer.write_all(&bytes[..7]).unwrap();
    writer.write_all(&bytes[7..split]).unwrap();
    writer.flush().unwrap();
    assert_contents(&observer, &bytes[..split]);
    // More than one ring's worth of uneven requests and a short tail.
    // Finish must drain them even without another explicit flush.
    for chunk in bytes[split..].chunks(65_537) {
        writer.write_all(chunk).unwrap();
    }
    let completed = writer.finish().unwrap();
    assert_contents(&completed, &bytes);
}

#[test]
fn sync_writer_flushes_and_finishes_large_output() {
    check_live_writer(Mode::Sync);
}

#[test]
fn automatic_writer_flushes_and_finishes_large_output() {
    check_live_writer(Mode::Auto);
}

#[test]
fn required_writer_flushes_and_finishes_large_output_when_supported() {
    if io_uring::IoUring::new(4).is_err() {
        return;
    }
    check_live_writer(Mode::Required);
}

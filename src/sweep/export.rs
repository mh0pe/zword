use std::collections::{BTreeMap, VecDeque};
use std::fs;
#[cfg(not(target_os = "macos"))]
use std::fs::OpenOptions;
#[cfg(not(unix))]
use std::io::Read;
use std::io::{BufWriter, Write};
#[cfg(any(not(unix), test))]
use std::io::{Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use anyhow::{Context, Result, ensure};
use base64::{engine::general_purpose::STANDARD, write::EncoderWriter};
use serde::Serialize;

use super::{
    MAX_SWEEP_PAGE_ENTRIES, SEAL_BYTES, SweepResult, SweepResultStatus, inventory::InventoryIndex,
    open_sweep_page_manifest, read_plan_record, read_sweep_entries, sealed_body, sweep_results,
    sync_directory, temporary_path,
};
use crate::batch_pack::{ExportPackDigest, RetainedPack};
use crate::capsule::BoundedArchive;
use crate::content_hash::Sha256;
use crate::decomp_store::SavedDecompilation;
use crate::decomp_store::visit_pseudocode_lines;
use crate::decompile::{Coverage, DecompilationStatus, SourceLine};
use crate::discovery::DiscoveryStatus;

#[cfg(target_os = "macos")]
struct MacExportParent {
    requested: PathBuf,
    path: PathBuf,
    directory: fs::File,
}

#[cfg(target_os = "macos")]
impl MacExportParent {
    #[allow(unsafe_code)]
    fn open(output: &Path) -> Result<Self> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        output
            .file_name()
            .context("export path requires a file name")?;
        let requested = output
            .parent()
            .context("export path requires a file name")?;
        let requested = if requested.as_os_str().is_empty() || requested == Path::new(".") {
            std::env::current_dir()?
        } else if requested.is_absolute() {
            requested.to_path_buf()
        } else {
            std::env::current_dir()?.join(requested)
        };
        crate::macos_path_trust::admit_original_path(
            &requested,
            crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
            false,
        )
        .with_context(|| crate::macos_path_trust::refusal("sweep export directory", &requested))?;
        let path = fs::canonicalize(&requested)?;
        let directory = crate::macos_path_trust::admit_open_path(
            &path,
            crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
        )
        .with_context(|| crate::macos_path_trust::refusal("sweep export directory", &path))?;
        let metadata = directory.metadata()?;
        ensure!(
            // SAFETY: geteuid takes no arguments and always succeeds.
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.permissions().mode() & 0o022 == 0,
            "export parent directory is not owner-controlled"
        );
        Ok(Self {
            requested,
            path,
            directory,
        })
    }

    fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            requested: self.requested.clone(),
            path: self.path.clone(),
            directory: self.directory.try_clone()?,
        })
    }

    #[allow(unsafe_code)]
    fn verify(&self) -> Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        crate::macos_path_trust::admit_original_path(
            &self.requested,
            crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
            false,
        )
        .with_context(|| {
            crate::macos_path_trust::refusal("sweep export directory", &self.requested)
        })?;
        ensure!(
            fs::canonicalize(&self.requested)? == self.path,
            "export parent alias changed"
        );
        crate::macos_path_trust::admit_fd(
            self.directory.as_raw_fd(),
            crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
        )
        .with_context(|| crate::macos_path_trust::refusal("sweep export directory", &self.path))?;
        let held = self.directory.metadata()?;
        let named = fs::symlink_metadata(&self.path)?;
        ensure!(
            held.is_dir()
                && named.is_dir()
                && !named.file_type().is_symlink()
                && (held.dev(), held.ino()) == (named.dev(), named.ino())
                // SAFETY: geteuid takes no arguments and always succeeds.
                && held.uid() == unsafe { libc::geteuid() }
                && held.permissions().mode() & 0o022 == 0,
            "export parent directory changed or is not owner-controlled"
        );
        Ok(())
    }

    fn name<'a>(&self, path: &'a Path) -> Result<&'a std::ffi::OsStr> {
        ensure!(
            path.parent() == Some(self.path.as_path()),
            "export path left its parent"
        );
        path.file_name().context("export path requires a file name")
    }

    #[allow(unsafe_code)]
    fn entry_id(&self, path: &Path) -> Result<Option<(u64, u64)>> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        let name = std::ffi::CString::new(self.name(path)?.as_bytes())?;
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: `self` holds the directory open, `name` is a C string, and
        // `metadata` is writable for the one stat that the call fills.
        if unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error.into());
        }
        // SAFETY: fstatat succeeded, and what it may have left alone was
        // zeroed, which is valid for every field.
        let metadata = unsafe { metadata.assume_init() };
        ensure!(
            metadata.st_mode & libc::S_IFMT == libc::S_IFREG,
            "export entry is not a regular file"
        );
        Ok(Some((metadata.st_dev as u64, metadata.st_ino as u64)))
    }

    #[allow(unsafe_code)]
    fn create_private(&self, path: &Path) -> Result<fs::File> {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        self.verify()?;
        let name = std::ffi::CString::new(self.name(path)?.as_bytes())?;
        // SAFETY: `self` holds the directory open, and `name` is a C string
        // that outlives the call. O_CREAT makes openat read a mode, which is
        // passed in the size that C gives a variadic `mode_t`.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("creating private export file");
        }
        // SAFETY: openat just created the file and returned this descriptor,
        // so nothing else owns it.
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let admitted = (|| -> Result<()> {
            crate::macos_path_trust::admit_fd(
                file.as_raw_fd(),
                crate::macos_path_trust::ObjectKind::ConfidentialFile,
            )
            .with_context(|| crate::macos_path_trust::refusal("sweep export staging file", path))?;
            let metadata = file.metadata()?;
            ensure!(
                // SAFETY: geteuid takes no arguments and always succeeds.
                metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.permissions().mode() & 0o077 == 0
                    && metadata.nlink() == 1,
                "private export file is not owner-only"
            );
            Ok(())
        })();
        if let Err(error) = admitted {
            let identity = Self::file_id(&file)?;
            drop(file);
            let _ = self.remove_if_identity(path, identity);
            return Err(error);
        }
        Ok(file)
    }

    fn file_id(file: &fs::File) -> Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }

    #[allow(unsafe_code)]
    fn remove_if_identity(&self, path: &Path, identity: (u64, u64)) -> Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        if self.entry_id(path)? != Some(identity) {
            return Ok(());
        }
        let name = std::ffi::CString::new(self.name(path)?.as_bytes())?;
        // SAFETY: `self` holds the directory open, and `name` is a C string.
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn publish(&self, temporary: &Path, output: &Path, file: &fs::File) -> Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        self.verify()?;
        crate::macos_path_trust::admit_fd(
            file.as_raw_fd(),
            crate::macos_path_trust::ObjectKind::ConfidentialFile,
        )
        .with_context(|| {
            crate::macos_path_trust::refusal("sweep export staging file", temporary)
        })?;
        let identity = Self::file_id(file)?;
        ensure!(
            self.entry_id(temporary)? == Some(identity),
            "private export name changed before publication"
        );
        let temporary_name = std::ffi::CString::new(self.name(temporary)?.as_bytes())?;
        let output_name = std::ffi::CString::new(self.name(output)?.as_bytes())?;
        // SAFETY: `self` holds the directory open, and both names are C
        // strings that outlive the call.
        if unsafe {
            libc::linkat(
                self.directory.as_raw_fd(),
                temporary_name.as_ptr(),
                self.directory.as_raw_fd(),
                output_name.as_ptr(),
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).context("publishing private export");
        }
        ensure!(
            self.entry_id(output)? == Some(identity),
            "published export identity differs from private file"
        );
        Ok(())
    }
}

/// Export one row per finalized candidate from an immutable native sweep.
/// The original input and its captured snapshot are not needed.
/// Publish the completed archive with no replacement of an existing file.
pub fn export_pseudocode(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    output: &Path,
) -> Result<usize> {
    export_pseudocode_with_progress(root, binary_id, sweep_id, output, &mut |_| {})
}

/// How far an export from the store is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportProgress {
    /// Rows written, of `candidate_count`.
    pub written: usize,
    pub candidate_count: usize,
}

/// [`export_pseudocode`], which reports after every page of rows.
pub fn export_pseudocode_with_progress(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    output: &Path,
    on_progress: &mut dyn FnMut(ExportProgress),
) -> Result<usize> {
    export_pseudocode_with_workers(root, binary_id, sweep_id, output, 1, on_progress)
}

/// Export a completed sweep with a bounded number of concurrent decoders.
/// The calling thread remains the sole output writer and progress reporter.
pub fn export_pseudocode_with_workers(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    output: &Path,
    workers: usize,
    on_progress: &mut dyn FnMut(ExportProgress),
) -> Result<usize> {
    let mut archive = ExportFile::open(output)?;
    let rows = write_sweep(
        archive.writer(),
        root,
        binary_id,
        sweep_id,
        workers,
        on_progress,
    )?;
    archive.publish(|| true)?;
    Ok(rows)
}

#[cfg(all(target_os = "linux", feature = "async-export"))]
type ExportWriter = super::uring::Writer;
#[cfg(not(all(target_os = "linux", feature = "async-export")))]
type ExportWriter = fs::File;

struct ExportFile {
    output: PathBuf,
    temporary: Option<PathBuf>,
    writer: Option<BufWriter<ExportWriter>>,
    sealed: bool,
    #[cfg(target_os = "macos")]
    parent: MacExportParent,
    #[cfg(target_os = "macos")]
    temporary_identity: (u64, u64),
    #[cfg(target_os = "macos")]
    sealed_file: Option<fs::File>,
}

fn sync_export(file: &fs::File) -> std::io::Result<()> {
    let _timing = crate::wall::enter(crate::wall::Stage::ExportSync);
    file.sync_all()
}

impl ExportFile {
    fn open(output: &Path) -> Result<Self> {
        #[cfg(not(all(target_os = "linux", feature = "async-export")))]
        ensure!(
            std::env::var_os("ZWORD_EXPORT_IO").is_none_or(|x| x != "required"),
            "required io_uring needs a Linux async-export build"
        );
        #[cfg(target_os = "macos")]
        let parent_guard = MacExportParent::open(output)?;
        #[cfg(target_os = "macos")]
        let parent = parent_guard.path.as_path();
        #[cfg(not(target_os = "macos"))]
        let parent = output
            .parent()
            .context("export path requires a file name")?;
        let temporary = temporary_path(parent)?;
        #[cfg(not(target_os = "macos"))]
        let mut options = OpenOptions::new();
        #[cfg(not(target_os = "macos"))]
        {
            options.write(true).create_new(true);
        }
        // Owner-only, as PendingSpool: the export holds the store's analysis
        // and is renamed into place with these permissions.
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(target_os = "macos")]
        let file = parent_guard.create_private(&temporary)?;
        #[cfg(not(target_os = "macos"))]
        let file = options
            .open(&temporary)
            .with_context(|| format!("creating an export beside {}", output.display()))?;
        #[cfg(target_os = "macos")]
        let temporary_identity = MacExportParent::file_id(&file)?;
        #[cfg(target_os = "macos")]
        let output = parent.join(
            output
                .file_name()
                .context("export path requires a file name")?,
        );
        #[cfg(not(target_os = "macos"))]
        let output = output.to_path_buf();
        #[cfg(all(target_os = "linux", feature = "async-export"))]
        let file =
            match super::uring::Mode::current().and_then(|mode| ExportWriter::new(file, mode)) {
                Ok(writer) => writer,
                Err(error) => {
                    let _ = fs::remove_file(&temporary);
                    return Err(error.into());
                }
            };
        Ok(Self {
            output,
            temporary: Some(temporary),
            writer: Some(BufWriter::with_capacity(128 << 10, file)),
            sealed: false,
            #[cfg(target_os = "macos")]
            parent: parent_guard,
            #[cfg(target_os = "macos")]
            temporary_identity,
            #[cfg(target_os = "macos")]
            sealed_file: None,
        })
    }

    fn writer(&mut self) -> &mut BufWriter<ExportWriter> {
        self.writer.as_mut().expect("private export has a writer")
    }

    fn finish_writing(&mut self) -> Result<fs::File> {
        let writer = self
            .writer
            .take()
            .context("private export has no writer")?
            .into_inner()
            .map_err(|error| error.into_error())?;
        #[cfg(all(target_os = "linux", feature = "async-export"))]
        let writer = writer.finish()?;
        Ok(writer)
    }

    fn detach_for_sync(&mut self) -> Result<ExportSeal> {
        #[cfg(target_os = "macos")]
        let parent = self.parent.try_clone()?;
        let file = self.finish_writing()?;
        Ok(ExportSeal {
            file: Some(file),
            temporary: self.temporary.take(),
            #[cfg(target_os = "macos")]
            parent,
            #[cfg(target_os = "macos")]
            temporary_identity: self.temporary_identity,
        })
    }

    fn publish(mut self, validate: impl FnOnce() -> bool) -> Result<bool> {
        #[cfg(target_os = "macos")]
        let held_file = if self.sealed {
            self.sealed_file
                .take()
                .context("sealed export has no held file")?
        } else {
            let file = self.finish_writing()?;
            if !self
                .temporary
                .as_deref()
                .is_some_and(crate::capsule::omit_draft_sync)
            {
                sync_export(&file)?;
            }
            file
        };
        #[cfg(not(target_os = "macos"))]
        if !self.sealed {
            let file = self.finish_writing()?;
            if !self
                .temporary
                .as_deref()
                .is_some_and(crate::capsule::omit_draft_sync)
            {
                sync_export(&file)?;
            }
        }
        let temporary = self
            .temporary
            .as_deref()
            .context("private export has no path")?;
        if !validate() {
            return Ok(false);
        }
        #[cfg(target_os = "macos")]
        {
            self.parent
                .publish(temporary, &self.output, &held_file)
                .with_context(|| format!("publishing export {}", self.output.display()))?;
            self.parent
                .remove_if_identity(temporary, self.temporary_identity)?;
            self.temporary = None;
        }
        #[cfg(not(target_os = "macos"))]
        {
            crate::store::publish_new(temporary, &self.output)
                .with_context(|| format!("publishing export {}", self.output.display()))?;
            let _ = fs::remove_file(temporary);
        }
        sync_directory(self.output.parent().expect("output parent was checked"))?;
        Ok(true)
    }
}

impl Drop for ExportFile {
    fn drop(&mut self) {
        drop(self.writer.take());
        #[cfg(target_os = "macos")]
        {
            drop(self.sealed_file.take());
        }
        if let Some(temporary) = self.temporary.take() {
            #[cfg(target_os = "macos")]
            {
                let _ = self
                    .parent
                    .remove_if_identity(&temporary, self.temporary_identity);
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = fs::remove_file(temporary);
            }
        }
    }
}

/// Owns both cleanup and the original write handle until an early sync has
/// finished. A native result retry can discard the archive during this sync.
pub(super) struct ExportSeal {
    file: Option<fs::File>,
    temporary: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    parent: MacExportParent,
    #[cfg(target_os = "macos")]
    temporary_identity: (u64, u64),
}

impl ExportSeal {
    pub(super) fn sync(&self) -> Result<()> {
        let file = self
            .file
            .as_ref()
            .context("missing private export handle")?;
        if !self
            .temporary
            .as_deref()
            .is_some_and(crate::capsule::omit_draft_sync)
        {
            sync_export(file)?;
        }
        Ok(())
    }
}

impl Drop for ExportSeal {
    fn drop(&mut self) {
        drop(self.file.take());
        if let Some(temporary) = self.temporary.take() {
            #[cfg(target_os = "macos")]
            {
                let _ = self
                    .parent
                    .remove_if_identity(&temporary, self.temporary_identity);
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = fs::remove_file(temporary);
            }
        }
    }
}

pub(super) enum ExportTarget<'a> {
    File(&'a Path),
    Retained,
}

enum ExportSink {
    File(ExportFile),
    Retained(BoundedArchive),
}

impl ExportSink {
    fn write_row(&mut self, result: &SweepResult, text: &FreshText) -> Result<()> {
        match self {
            Self::File(file) => write_fresh_row(file.writer(), result, text),
            Self::Retained(archive) => write_fresh_row(archive, result, text),
        }
    }

    fn write_checked(&mut self, source: Option<(&Path, &str)>, result: &SweepResult) -> Result<()> {
        let (root, binary_id) = source.context("oversized export row is not committed")?;
        let Self::File(file) = self else {
            anyhow::bail!("retained export requires buffered text");
        };
        write_row(file.writer(), root, binary_id, result)
    }

    fn write_pending(&mut self, encoded: &[u8]) -> std::io::Result<()> {
        match self {
            Self::File(file) => file.writer().write_all(encoded),
            Self::Retained(archive) => archive.write_all(encoded),
        }
    }
}

struct ExportEvidence {
    root: PathBuf,
    sweep_directory: PathBuf,
    plan: ExportPlan,
    results: Vec<String>,
    pack_directory: PathBuf,
    function_directory: PathBuf,
    packs: Vec<ExportPackDigest>,
    readers: usize,
}

impl ExportEvidence {
    fn verify(&self, rows: usize) -> Result<()> {
        self.plan.verify(&self.root, &self.sweep_directory)?;
        let (results, index) = self.result_index(rows)?;
        index.verify_export_batches(&results, &self.results)?;
        ensure!(
            path_absent(&self.function_directory),
            "fresh export has loose artifacts"
        );
        ExportPackDigest::verify_set(&self.packs, &self.pack_directory, self.readers)
    }

    fn result_index(&self, rows: usize) -> Result<(PathBuf, sweep_results::ResultIndex)> {
        let results = sweep_results::checked_directory(&self.sweep_directory, "results", false)?;
        let index = sweep_results::scan_for_store(&self.root, &results, rows)?;
        Ok((results, index))
    }
}

pub(crate) struct RetainedBulk {
    pub(crate) packs: Vec<RetainedPack>,
    pub(crate) batches: Vec<sweep_results::EncodedBatch>,
    pub(crate) statuses: Vec<SweepResultStatus>,
}

/// Producer evidence and the corresponding private TSV. The caller must
/// match the sealed plan and every bulk digest against the retained members.
pub(crate) struct RetainedExport {
    pub(crate) rows: usize,
    pub(crate) archive: Vec<u8>,
    pub(crate) plan_seal: [u8; SEAL_BYTES],
    pub(crate) packs: Vec<ExportPackDigest>,
    pub(crate) batches: Vec<(String, String)>,
    pub(crate) bulk: Option<RetainedBulk>,
}

enum PendingRow {
    Buffered(Vec<u8>),
    Checked(Box<SweepResult>),
    Spilled(SpilledRow),
}

struct SpilledRow {
    offset: u64,
    bytes: u64,
    sha256: [u8; 32],
}

/// One lazily opened scratch file for a run of out-of-order rows. A short
/// write, damaged row or bound discards the private tee, not the sweep.
struct PendingSpool {
    // Reuse one initialized buffer for every verified row of this spool.
    scratch: Vec<u8>,
    path: PathBuf,
    file: Option<fs::File>,
    bytes: u64,
    #[cfg(target_os = "macos")]
    parent: MacExportParent,
    #[cfg(target_os = "macos")]
    identity: (u64, u64),
}

impl PendingSpool {
    fn open(output: &Path) -> Result<Self> {
        #[cfg(not(all(target_os = "linux", feature = "async-export")))]
        ensure!(
            std::env::var_os("ZWORD_EXPORT_IO").is_none_or(|x| x != "required"),
            "required io_uring needs a Linux async-export build"
        );
        #[cfg(target_os = "macos")]
        let parent = MacExportParent::open(output)?;
        #[cfg(target_os = "macos")]
        let path = temporary_path(&parent.path)?;
        #[cfg(not(target_os = "macos"))]
        let path = temporary_path(output.parent().context("missing export directory")?)?;
        #[cfg(not(target_os = "macos"))]
        let mut options = OpenOptions::new();
        #[cfg(not(target_os = "macos"))]
        {
            options.read(true).write(true).create_new(true);
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(target_os = "macos")]
        let file = parent.create_private(&path)?;
        #[cfg(not(target_os = "macos"))]
        let file = options.open(&path)?;
        #[cfg(target_os = "macos")]
        let identity = MacExportParent::file_id(&file)?;
        Ok(Self {
            path,
            file: Some(file),
            scratch: Vec::new(),
            bytes: 0,
            #[cfg(target_os = "macos")]
            parent,
            #[cfg(target_os = "macos")]
            identity,
        })
    }

    #[cfg(test)]
    fn append(&mut self, encoded: &[u8]) -> Result<SpilledRow> {
        self.append_row(encoded, None)
    }

    fn append_row(&mut self, encoded: &[u8], digest: Option<[u8; 32]>) -> Result<SpilledRow> {
        const MAX_SPOOL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
        let bytes = encoded.len() as u64;
        let end = self
            .bytes
            .checked_add(bytes)
            .context("export spool size overflow")?;
        ensure!(end <= MAX_SPOOL_BYTES, "fresh export spool limit reached");
        let file = self.file.as_mut().expect("open export spool");
        // Appends interleave with replay at unrelated offsets.
        #[cfg(unix)]
        file.write_all_at(encoded, self.bytes)?;
        #[cfg(not(unix))]
        {
            file.seek(SeekFrom::Start(self.bytes))?;
            file.write_all(encoded)?;
        }
        let row = SpilledRow {
            offset: self.bytes,
            bytes,
            sha256: digest.unwrap_or_else(|| Sha256::digest(encoded)),
        };
        self.bytes = end;
        Ok(row)
    }

    fn replay(&mut self, sink: &mut ExportSink, row: &SpilledRow) -> Result<()> {
        let file = self.file.as_mut().expect("open export spool");
        #[cfg(not(unix))]
        file.seek(SeekFrom::Start(row.offset))?;
        // Only the still-private archive receives bytes before this check
        // finishes. A mismatch discards it before it can be linked.
        let mut verified = Sha256::new();
        let buffer = &mut self.scratch;
        buffer.resize(16 * 1024, 0);
        let mut remaining = row.bytes;
        while remaining != 0 {
            let len = remaining.min(buffer.len() as u64) as usize;
            let chunk = &mut buffer[..len];
            #[cfg(unix)]
            file.read_exact_at(chunk, row.offset + (row.bytes - remaining))?;
            #[cfg(not(unix))]
            file.read_exact(chunk)?;
            verified.update(&*chunk);
            sink.write_pending(chunk)?;
            remaining -= len as u64;
        }
        let digest = verified.finalize();
        ensure!(
            digest == row.sha256,
            "fresh export spool row failed SHA-256 verification"
        );
        Ok(())
    }
}

// Only the publisher writes the TSV. Readers borrow a contiguous prefix
// of the reorder map until all its output has been consumed. At most two
// chunks per reader, four readers, and 2 MiB per chunk (16 MiB total).
#[cfg(unix)]
#[derive(Default)]
struct SpoolChunk<'a> {
    rows: Vec<&'a PendingRow>,
    bytes: Vec<u8>,
    stream: Option<&'a SweepResult>,
}

#[cfg(unix)]
impl<'a> SpoolChunk<'a> {
    const LIMIT: usize = 2 << 20;

    fn fill(&mut self, rows: &mut std::iter::Peekable<impl Iterator<Item = &'a PendingRow>>) {
        let mut total = 0;
        while self.rows.len() < 128
            && let Some(&row) = rows.peek()
        {
            let size = match row {
                PendingRow::Buffered(data) => data.len(),
                PendingRow::Spilled(row) => usize::try_from(row.bytes).unwrap_or(usize::MAX),
                // Give each checked row its own bounded writer.
                PendingRow::Checked(_) => Self::LIMIT,
            };
            if size > Self::LIMIT || !self.rows.is_empty() && total + size > (256 << 10) {
                break;
            }
            // A wide single row must not double a reused buffer past the
            // limit. Limited handles growth separately on checked rows.
            if size > (256 << 10) && !matches!(row, PendingRow::Checked(_)) {
                self.bytes.reserve_exact(size);
            }
            self.rows.push(row);
            rows.next();
            total += size;
        }
    }

    fn read(mut self, file: &fs::File, committed: Option<(&Path, &str)>) -> Result<Self> {
        for row in self.rows.drain(..) {
            match row {
                PendingRow::Buffered(data) => self.bytes.extend_from_slice(data),
                PendingRow::Spilled(row) => {
                    let start = self.bytes.len();
                    self.bytes.resize(start + row.bytes as usize, 0);
                    let data = &mut self.bytes[start..];
                    file.read_exact_at(data, row.offset)?;
                    ensure!(
                        Sha256::digest(&*data) == row.sha256,
                        "fresh export spool row failed SHA-256 verification"
                    );
                }
                PendingRow::Checked(result) => {
                    let (root, binary_id) =
                        committed.context("oversized export row is not committed")?;
                    let mut full = false;
                    let mut writer = Limited {
                        bytes: &mut self.bytes,
                        full: &mut full,
                        limit: Self::LIMIT,
                    };
                    let status = write_row(&mut writer, root, binary_id, result);
                    if full {
                        // The ordinary checked writer restarts this whole
                        // row. Never emit a partial speculative encoding.
                        self.bytes.clear();
                        self.stream = Some(result);
                    } else {
                        status?;
                    }
                }
            }
        }
        Ok(self)
    }

    fn emit(&mut self, sink: &mut ExportSink, committed: Option<(&Path, &str)>) -> Result<()> {
        if let Some(result) = self.stream.take() {
            sink.write_checked(committed, result)?;
        } else {
            sink.write_pending(&self.bytes)?;
            self.bytes.clear();
        }
        Ok(())
    }
}

#[cfg(unix)]
impl PendingSpool {
    fn replay_prefix(
        &self,
        sink: &mut ExportSink,
        pending: &BTreeMap<usize, PendingRow>,
        next: usize,
        committed: Option<(&Path, &str)>,
        readers: usize,
    ) -> Result<usize> {
        type Job<'a> = (SpoolChunk<'a>, mpsc::SyncSender<Result<SpoolChunk<'a>>>);
        let file = self.file.as_ref().expect("open export spool");
        std::thread::scope(|scope| {
            let (send, jobs) = mpsc::sync_channel::<Job<'_>>(2 * readers);
            let jobs = Arc::new(Mutex::new(jobs));
            let mut started = 0;
            for _ in 0..readers {
                let jobs = Arc::clone(&jobs);
                let worker = std::thread::Builder::new()
                    .name("zword-spool".to_owned())
                    .spawn_scoped(scope, move || {
                        loop {
                            let job = jobs.lock().expect("spool queue poisoned").recv();
                            let Ok((chunk, done)) = job else { break };
                            if done
                                .send(guarded_decode(|| chunk.read(file, committed)))
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                if worker.is_err() {
                    break;
                }
                started += 1;
            }
            drop(jobs);
            if started == 0 {
                return Ok(0);
            }
            let mut rows = pending
                .iter()
                .enumerate()
                .map_while(|(i, (&index, row))| (index == next + i).then_some(row))
                .fuse()
                .peekable();
            let mut queue = VecDeque::<mpsc::Receiver<Result<SpoolChunk<'_>>>>::new();
            let mut count = 0;
            while rows.peek().is_some() {
                let mut chunk = if queue.len() == 2 * started {
                    let mut chunk = queue.pop_front().expect("full queue").recv()??;
                    chunk.emit(sink, committed)?;
                    chunk
                } else {
                    SpoolChunk::default()
                };
                chunk.fill(&mut rows);
                if chunk.rows.is_empty() {
                    // A spill above the limit uses the serial streaming path.
                    break;
                }
                count += chunk.rows.len();
                let (done, result) = mpsc::sync_channel(1);
                ensure!(
                    send.send((chunk, done)).is_ok(),
                    "spool readers disconnected"
                );
                queue.push_back(result);
            }
            drop(send);
            for result in queue {
                result.recv()??.emit(sink, committed)?;
            }
            Ok(count)
        })
    }
}

impl Drop for PendingSpool {
    fn drop(&mut self) {
        drop(self.file.take());
        #[cfg(target_os = "macos")]
        {
            let _ = self.parent.remove_if_identity(&self.path, self.identity);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Staged text may be discarded at any point before all the corresponding
/// results have been committed. Publication uses the regular export barrier.
pub struct StagedPseudocodeExport {
    sink: ExportSink,
    evidence: ExportEvidence,
    bulk: Option<RetainedBulk>,
    pending: BTreeMap<usize, PendingRow>,
    pending_bytes: usize,
    checked_pending: usize,
    spool: Option<PendingSpool>,
    pub(super) next_index: usize,
}

impl StagedPseudocodeExport {
    pub(super) fn open(
        target: ExportTarget<'_>,
        root: &Path,
        sweep_directory: PathBuf,
        plan: ExportPlan,
        pack_directory: PathBuf,
        function_directory: PathBuf,
        workers: usize,
    ) -> Result<Self> {
        ensure!(
            path_absent(&function_directory),
            "fresh export requires no loose artifacts"
        );
        Ok(Self {
            sink: match target {
                ExportTarget::File(output) => ExportSink::File(ExportFile::open(output)?),
                ExportTarget::Retained => ExportSink::Retained(BoundedArchive::default()),
            },
            evidence: ExportEvidence {
                root: root.to_owned(),
                sweep_directory,
                plan,
                results: Vec::new(),
                pack_directory,
                function_directory,
                packs: Vec::new(),
                readers: workers.clamp(1, 4),
            },
            bulk: None,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            checked_pending: 0,
            spool: None,
            next_index: 0,
        })
    }

    pub(super) fn push(
        &mut self,
        index: usize,
        result: &SweepResult,
        text: FreshText,
        committed: Option<(&Path, &str)>,
    ) -> Result<()> {
        ensure!(
            index >= self.next_index && !self.pending.contains_key(&index) && text.matches(result),
            "fresh export row does not match a new pinned result"
        );
        // Wide captures are only eligible on the durable file path. Keep
        // the original small-body limit for private and retained exports.
        let committed_file = committed.is_some() && matches!(&self.sink, ExportSink::File(_));
        ensure!(
            text.is_buffered() || committed_file,
            "unbuffered row requires a committed file export"
        );
        let buffered = text.body.is_some();
        if index > self.next_index {
            // Other workers can finish later candidates before the row the
            // writer needs. Keep the existing memory budget for encoded rows.
            // Only a private file export can spill additional bodies.
            // A sweep that analyzes callees before their callers can keep most
            // rows of a large image back until an early one is done: about 60
            // bytes of memory for each, and its row in the scratch file.
            const MAX_PENDING_ROWS: usize = 256;
            const MAX_PENDING_BYTES: usize = 2 * 1024 * 1024;
            const MAX_SPOOLED_ROWS: usize = if cfg!(test) { 400 } else { 1 << 20 };
            const MAX_CHECKED_ROWS: usize = 1 << 14;
            let spill = committed_file;
            let row_limit = if spill {
                MAX_SPOOLED_ROWS
            } else {
                MAX_PENDING_ROWS
            };
            ensure!(
                self.pending.len() < row_limit,
                "fresh export row limit reached"
            );
            let pending = if buffered {
                let digest = text.assembled.map(|(_, digest)| digest);
                let encoded = text.into_row(result)?;
                let bytes = self.pending_bytes + encoded.capacity();
                if self.pending.len() < MAX_PENDING_ROWS && bytes <= MAX_PENDING_BYTES {
                    self.pending_bytes = bytes;
                    PendingRow::Buffered(encoded)
                } else {
                    ensure!(spill, "fresh export text limit reached");
                    let ExportSink::File(file) = &self.sink else {
                        unreachable!("only file exports can spill");
                    };
                    if self.spool.is_none() {
                        self.spool = Some(PendingSpool::open(&file.output)?);
                    }
                    let spool = self.spool.as_mut().expect("initialized export spool");
                    PendingRow::Spilled(spool.append_row(&encoded, digest)?)
                }
            } else {
                // The committed pack owns the text. Bound these heap-backed
                // descriptors separately from the offset-only spool index.
                ensure!(
                    self.checked_pending
                        < if spill {
                            MAX_CHECKED_ROWS
                        } else {
                            MAX_PENDING_ROWS
                        },
                    "fresh export checked row limit reached"
                );
                self.checked_pending += 1;
                PendingRow::Checked(Box::new(result.clone()))
            };
            self.pending.insert(index, pending);
            return Ok(());
        }
        if buffered {
            self.sink.write_row(result, &text)?;
        } else {
            self.sink.write_checked(committed, result)?;
        }
        self.next_index += 1;
        // A late gap in callee-first order can release almost the whole
        // sweep at once. Keep small drains and non-positional I/O serial.
        #[cfg(unix)]
        if let Some(spool) = &self.spool
            && self.evidence.readers > 1
            && self.pending.len() >= 128
            && self
                .pending
                .keys()
                .take(128)
                .copied()
                .eq(self.next_index..self.next_index + 128)
        {
            let count = spool.replay_prefix(
                &mut self.sink,
                &self.pending,
                self.next_index,
                committed,
                self.evidence.readers,
            )?;
            for _ in 0..count {
                let (index, row) = self.pending.pop_first().expect("replayed pending row");
                debug_assert_eq!(index, self.next_index);
                match row {
                    PendingRow::Buffered(encoded) => self.pending_bytes -= encoded.capacity(),
                    PendingRow::Checked(_) => self.checked_pending -= 1,
                    PendingRow::Spilled(_) => {}
                }
                self.next_index += 1;
            }
        }
        while let Some(pending) = self.pending.remove(&self.next_index) {
            match pending {
                PendingRow::Buffered(encoded) => {
                    self.pending_bytes -= encoded.capacity();
                    self.sink.write_pending(&encoded)?;
                }
                PendingRow::Checked(result) => {
                    self.checked_pending -= 1;
                    self.sink.write_checked(committed, &result)?;
                }
                PendingRow::Spilled(row) => self
                    .spool
                    .as_mut()
                    .context("missing export spool")?
                    .replay(&mut self.sink, &row)?,
            }
            self.next_index += 1;
        }
        if self.pending.is_empty() {
            self.spool = None;
        }
        Ok(())
    }

    /// The final serial group can write its exact TSV rows before the native
    /// result barrier. The private path still cannot be linked until those
    /// results are durable and all stored evidence passes normal validation.
    pub(super) fn stage_final_group(
        archive: &mut Option<Self>,
        rows: &[(usize, SweepResult)],
        fresh: &mut [Option<FreshText>],
    ) -> Result<Option<ExportSeal>> {
        let Some(staged) = archive.as_mut() else {
            return Ok(None);
        };
        if !matches!(&staged.sink, ExportSink::File(_))
            || !staged.pending.is_empty()
            || rows.len() != fresh.len()
            || staged.next_index.checked_add(rows.len())
                != Some(staged.evidence.plan.inventory.candidate_count)
            || !rows
                .iter()
                .zip(fresh.iter())
                .enumerate()
                .all(|(offset, ((index, _), text))| {
                    *index == staged.next_index + offset
                        && text.as_ref().is_some_and(FreshText::is_buffered)
                })
        {
            return Ok(None);
        }
        for ((index, row), text) in rows.iter().zip(fresh) {
            staged.push(
                *index,
                row,
                text.take().context("missing final export row")?,
                None,
            )?;
        }
        let ExportSink::File(file) = &mut staged.sink else {
            unreachable!("early sync requires a private file")
        };
        file.detach_for_sync().map(Some)
    }

    pub(super) fn finish_early_sync(&mut self, mut seal: ExportSeal) {
        let ExportSink::File(file) = &mut self.sink else {
            unreachable!("early sync requires a private file")
        };
        file.temporary = seal.temporary.take();
        #[cfg(target_os = "macos")]
        {
            file.sealed_file = seal.file.take();
        }
        file.sealed = true;
    }

    #[cfg(test)]
    pub(super) fn sealed_privately(&self) -> bool {
        matches!(&self.sink, ExportSink::File(file) if file.sealed)
    }

    pub(super) fn wants_private_bulk(&self) -> bool {
        matches!(&self.sink, ExportSink::Retained(_))
    }

    pub(super) fn record_bulk(
        &mut self,
        packs: Vec<RetainedPack>,
        batches: Vec<sweep_results::EncodedBatch>,
        statuses: Vec<SweepResultStatus>,
    ) {
        debug_assert!(self.bulk.is_none());
        self.bulk = Some(RetainedBulk {
            packs,
            batches,
            statuses,
        });
    }

    pub(crate) fn has_private_bulk(&self) -> bool {
        self.bulk.is_some()
    }

    pub(super) fn record_pack(&mut self, pack: ExportPackDigest) -> Result<()> {
        const MAX_FRESH_PACKS: usize = 1 << 16;
        ensure!(
            self.evidence.packs.len() < MAX_FRESH_PACKS,
            "fresh export pack limit reached"
        );
        self.evidence.packs.push(pack);
        Ok(())
    }

    pub(super) fn record_batch(
        archive: &mut Option<Self>,
        batch: &sweep_results::StagedBatch,
    ) -> Result<()> {
        const MAX_FRESH_BATCHES: usize = 1 << 16;
        if let Some(staged) = archive {
            ensure!(
                staged.evidence.results.len() < MAX_FRESH_BATCHES,
                "fresh export batch limit reached"
            );
            staged.evidence.results.push(batch.name().to_owned());
        }
        Ok(())
    }

    /// Authenticate the sealed plan and the durable files that supply this
    /// archive. A failed check requests the ordinary checked export.
    pub fn publish(self) -> Result<Option<usize>> {
        let ExportSink::File(file) = self.sink else {
            anyhow::bail!("native export requires a private file");
        };
        let published = file.publish(|| self.evidence.verify(self.next_index).is_ok())?;
        Ok(published.then_some(self.next_index))
    }

    /// Collect the same pinned filename and plan evidence used by the file
    /// tee. The capsule builder verifies the exact buffers it will encode.
    pub(crate) fn finish_retained(self) -> Option<RetainedExport> {
        let ExportSink::Retained(archive) = self.sink else {
            return None;
        };
        let batches = if self.bulk.is_some() {
            Vec::new()
        } else {
            let (_, index) = self.evidence.result_index(self.next_index).ok()?;
            index.retained_export_batches(&self.evidence.results).ok()?
        };
        Some(RetainedExport {
            rows: self.next_index,
            archive: archive.into_bytes(),
            plan_seal: self.evidence.plan.seal,
            packs: self.evidence.packs,
            batches,
            bulk: self.bulk,
        })
    }
}

fn path_absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

#[derive(Clone)]
pub(super) struct ExportPlan {
    seal: [u8; SEAL_BYTES],
    inventory: InventoryIndex,
}

impl ExportPlan {
    pub(super) fn new((seal, inventory): ([u8; SEAL_BYTES], InventoryIndex)) -> Self {
        Self { seal, inventory }
    }

    fn verify(&self, root: &Path, directory: &Path) -> Result<()> {
        let bytes = read_plan_record(root, &directory.join("manifest.json"))?;
        ensure!(
            bytes.starts_with(&self.seal) && sealed_body(&bytes)?.is_some(),
            "fresh export sweep plan has changed"
        );
        self.inventory.verify_export_candidates(root, directory)
    }
}

const MAX_FRESH_TEXT_BYTES: usize = 64 * 1024;

// Avoid reopening wide rows on the serial publisher. Charge the full
// raw body to one shared sweep budget until the worker or publisher drops
// its capture. No worker waits for credit, including after cancellation.
const WIDE_TEXT_LIMIT: usize = 1 << 20;
const WIDE_TEXT_BUDGET: usize = 8 << 20;

struct WideText {
    used: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for WideText {
    fn drop(&mut self) {
        self.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// A newly produced row and its identifying summary. If a body cannot
/// be buffered, the committed semantic pin still supplies its text.
pub(super) struct FreshText {
    artifact_id: String,
    graph_artifact_id: String,
    address: u64,
    status: DecompilationStatus,
    coverage: Coverage,
    line_count: usize,
    body: Option<Vec<u8>>,
    // Release credit after dropping the body.
    wide: Option<WideText>,
    // The worker hashes the completed row while it is still hot. The
    // publisher can spill it unchanged, and replay verifies the bytes read.
    assembled: Option<(SweepResultStatus, [u8; 32])>,
    library_types: Option<crate::decompile::library_types::TypeCounts>,
    return_value: Option<DroppedReturn>,
}

thread_local! {
    // Only scratch from a successful conversion returns to this thread.
    // Pending rows and wide-row credit retain their existing ownership.
    static RAW_ROW: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

fn take_raw_row(bytes: usize) -> Vec<u8> {
    if bytes > MAX_FRESH_TEXT_BYTES {
        return Vec::with_capacity(bytes);
    }
    let mut row = RAW_ROW.try_with(std::cell::Cell::take).unwrap_or_default();
    row.reserve_exact(bytes);
    row
}

fn append_body(raw: &[u8], dst: &mut Vec<u8>, size: usize) -> Result<()> {
    let start = dst.len();
    #[cfg(feature = "base64-simd")]
    base64_simd::STANDARD.encode_append(raw, dst);
    #[cfg(not(feature = "base64-simd"))]
    {
        use base64::Engine;
        dst.resize(start + size, 0);
        let written = STANDARD.encode_slice(raw, &mut dst[start..])?;
        ensure!(written == size, "incomplete Base64 row");
    }
    ensure!(dst.len() - start == size, "incomplete Base64 row");
    Ok(())
}

impl FreshText {
    pub(super) fn capture(
        artifact: &SavedDecompilation,
        lines: &[SourceLine],
        used: &Arc<AtomicUsize>,
    ) -> Option<Self> {
        let bytes = lines
            .iter()
            .try_fold(lines.len().saturating_sub(1), |total, line| {
                let total = total.checked_add(line.text.len())?;
                (total <= WIDE_TEXT_LIMIT).then_some(total)
            });
        if lines.len() != artifact.line_count {
            return None;
        }
        let mut wide = None;
        let body = bytes.and_then(|bytes| {
            if bytes > MAX_FRESH_TEXT_BYTES {
                used.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                    (current <= WIDE_TEXT_BUDGET - bytes).then(|| current + bytes)
                })
                .ok()?;
                wide = Some(WideText {
                    used: Arc::clone(used),
                    bytes,
                });
            }
            let mut body = take_raw_row(bytes);
            for (index, line) in lines.iter().enumerate() {
                if index != 0 {
                    body.push(b'\n');
                }
                body.extend_from_slice(line.text.as_bytes());
            }
            Some(body)
        });
        Some(Self {
            wide,
            artifact_id: artifact.artifact_id.clone(),
            graph_artifact_id: artifact.graph_artifact_id.clone(),
            address: artifact.address,
            status: artifact.status,
            coverage: artifact.coverage.clone(),
            line_count: artifact.line_count,
            body,
            assembled: None,
            library_types: artifact.library_types.as_ref().map(|types| types.counts),
            return_value: dropped_return(artifact.library_types.as_ref()),
        })
    }

    // May be used before commit, including by a private bulk export.
    pub(super) fn is_buffered(&self) -> bool {
        self.body.is_some() && self.wide.is_none()
    }

    fn matches(&self, result: &SweepResult) -> bool {
        matches!(
            result.status,
            SweepResultStatus::Complete | SweepResultStatus::Partial
        ) && self
            .assembled
            .is_none_or(|(status, _)| status == result.status)
            && Some(self.artifact_id.as_str()) == result.decompilation_artifact_id.as_deref()
            && Some(self.graph_artifact_id.as_str()) == result.graph_artifact_id.as_deref()
            && Some(self.status) == result.decompilation_status
            && self.address == result.address
    }

    // Run on the analysis worker once the final sweep status is known. Replace
    // the raw body only when the entire row fits its existing byte budget.
    // A miss leaves the original buffered or committed-row path unchanged.
    pub(super) fn assemble(&mut self, result: &SweepResult) {
        let Some(body) = &self.body else { return };
        let encoded_len = body.len().div_ceil(3) * 4;
        if self.assembled.is_some() || encoded_len >= MAX_FRESH_TEXT_BYTES || !self.matches(result)
        {
            return;
        }
        let _timing = crate::wall::enter(crate::wall::Stage::Write);
        let mut encoded = Vec::with_capacity((encoded_len + 768).min(MAX_FRESH_TEXT_BYTES));
        let mut full = false;
        let mut target = Limited {
            bytes: &mut encoded,
            full: &mut full,
            limit: MAX_FRESH_TEXT_BYTES,
        };
        // Encode directly into the final bounded row. The prefix has
        // already been written and neither JSON nor the newline can
        // exceed the same Limited writer's remaining space. Failure
        // discards only this candidate buffer, preserving the raw body.
        let assembled = write_row_fields(&mut target, result, |target, pin| {
            let start = target.bytes.len();
            ensure!(
                encoded_len <= target.limit - start
                    && encoded_len <= target.bytes.capacity() - start,
                "encoded text exceeds prepared row"
            );
            append_body(body, target.bytes, encoded_len)?;
            Ok(self.details(pin))
        });
        if assembled.is_ok() && !full && encoded.capacity() <= MAX_FRESH_TEXT_BYTES {
            self.assembled = Some((result.status, Sha256::digest(&encoded)));
            if let Some(mut raw) = self.body.replace(encoded)
                && raw.capacity() <= MAX_FRESH_TEXT_BYTES
            {
                raw.clear();
                let _ = RAW_ROW.try_with(|slot| slot.set(raw));
            }
        }
    }

    fn details<'a>(&self, pin: &'a str) -> TextDetails<'a> {
        TextDetails {
            status: self.status,
            coverage: ExportCoverage(self.coverage.clone()),
            line_count: self.line_count,
            decompilation_artifact_id: pin,
            library_types: self.library_types,
            return_value: self.return_value.clone(),
        }
    }

    fn into_row(mut self, result: &SweepResult) -> Result<Vec<u8>> {
        if self.assembled.is_some() {
            ensure!(self.matches(result), "prepared export row changed");
            return self.body.take().context("missing assembled export row");
        }
        let mut encoded = Vec::with_capacity(
            self.body
                .as_ref()
                .map_or(0, |body| body.len().div_ceil(3) * 4 + 768),
        );
        write_fresh_row(&mut encoded, result, &self)?;
        Ok(encoded)
    }

    #[cfg(test)]
    pub(super) fn defer_text(&mut self) {
        self.body = None;
        self.assembled = None;
    }
}

// Make a publication batch independently dispatchable. Splitting the old
// two-batch jobs in half lets a free reader pass a slow batch even when the
// writer is blocked on the oldest result. Bound the full reorder window by
// (readers + 2) * 8 MiB and (readers + 2) * 64 rows, including completed jobs.
// Grow on demand. A 512 KiB cap sent wide batches back to the serial writer.
const CHUNK_BYTES: usize = 4 * 1024 * 1024;
const MAX_READERS: usize = 8;

fn replay_depth(count: usize, readers: usize) -> usize {
    // Short sweeps already used one batch per job. Keep their old row cap.
    if count < readers * MAX_SWEEP_PAGE_ENTRIES {
        readers + 2
    } else {
        2 * (readers + 2)
    }
}

// Feedback comes from completed chunks in output order, never a racing clock.
struct ChunkWidth {
    rows: usize,
}

impl ChunkWidth {
    fn new() -> Self {
        Self {
            rows: sweep_results::MAX_BATCH_ROWS,
        }
    }

    fn observe(&mut self, chunk: &Chunk) {
        let rows = chunk.encoded.len();
        if rows != self.rows {
            // Ignore partial pages and stale feedback from earlier widths.
            return;
        }
        if chunk.bytes.len() >= CHUNK_BYTES * 3 / 4 || chunk.encoded.iter().any(Option::is_none) {
            self.rows = (self.rows / 2).max(4);
        } else if chunk.bytes.len() <= CHUNK_BYTES / 4 {
            self.rows = (self.rows * 2).min(sweep_results::MAX_BATCH_ROWS);
        }
    }

    fn for_page(&self, remaining: usize, readers: usize) -> usize {
        // Only split the last page. Splitting earlier breaks batch alignment
        // and can leave a tiny extra job on every penultimate full page.
        if remaining > MAX_SWEEP_PAGE_ENTRIES {
            self.rows
        } else {
            self.rows.min(remaining.div_ceil(readers).max(4))
        }
    }
}

enum OutputPart {
    Bytes(std::ops::Range<usize>),
    Stream(usize),
}

#[derive(Default)]
struct Chunk {
    rows: Vec<SweepResult>,
    bytes: Vec<u8>,
    // (first member of the publication batch, position in output order)
    order: Vec<(usize, usize)>,
    encoded: Vec<Option<std::ops::Range<usize>>>,
    output: Vec<OutputPart>,
}

struct Limited<'a> {
    bytes: &'a mut Vec<u8>,
    full: &'a mut bool,
    limit: usize,
}

impl Write for Limited<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            *self.full = true;
            return Err(std::io::Error::other("stream oversized export row"));
        }
        // Growth past half the limit would otherwise double capacity
        // beyond the budget and make a valid fresh row fall back to serial.
        if self.bytes.capacity() > self.limit / 2
            && self.bytes.len() + bytes.len() > self.bytes.capacity()
        {
            self.bytes.reserve_exact(self.limit - self.bytes.len());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Chunk {
    fn push(&mut self, anchor: usize, row: SweepResult) {
        self.order.push((anchor, self.rows.len()));
        self.rows.push(row);
    }

    fn decode(mut self, root: &Path, binary_id: &str) -> Result<Self> {
        let _timing = crate::wall::enter(crate::wall::Stage::Replay);
        self.bytes.clear();
        self.encoded.clear();
        self.encoded.resize(self.rows.len(), None);
        self.order.sort_unstable();
        let mut skipped_large = 0;
        for &(_, slot) in &self.order {
            let row = &self.rows[slot];
            let start = self.bytes.len();
            let mut full = false;
            let mut target = Limited {
                bytes: &mut self.bytes,
                full: &mut full,
                limit: CHUNK_BYTES,
            };
            let answer = write_row(&mut target, root, binary_id, row);
            if full {
                self.bytes.truncate(start);
                // Stream this row in its original position but keep decoding
                // small followers even past the halfway mark. Bound discarded
                // prefixes and stop speculating near the byte ceiling.
                if skipped_large < 2 && CHUNK_BYTES - start >= CHUNK_BYTES / 16 {
                    skipped_large += 1;
                    continue;
                }
                break;
            }
            answer.with_context(|| format!("exporting candidate {:#x}", row.address))?;
            self.encoded[slot] = Some(start..self.bytes.len());
        }
        self.assemble();
        Ok(self)
    }

    // Readers recover address order and join adjacent runs before handing
    // the chunk to the writer. The plan borrows offsets, never copies bytes.
    fn assemble(&mut self) {
        self.output.clear();
        for (slot, span) in self.encoded.iter().enumerate() {
            if let Some(span) = span {
                if let Some(OutputPart::Bytes(run)) = self.output.last_mut()
                    && span.start == run.end
                {
                    run.end = span.end;
                } else {
                    self.output.push(OutputPart::Bytes(span.clone()));
                }
            } else {
                self.output.push(OutputPart::Stream(slot));
            }
        }
    }

    fn emit(&mut self, writer: &mut impl Write, root: &Path, binary_id: &str) -> Result<()> {
        let _timing = crate::wall::enter(crate::wall::Stage::Write);
        for part in self.output.drain(..) {
            match part {
                OutputPart::Bytes(run) => writer.write_all(&self.bytes[run])?,
                OutputPart::Stream(slot) => {
                    let row = &self.rows[slot];
                    write_row(writer, root, binary_id, row)
                        .with_context(|| format!("exporting candidate {:#x}", row.address))?;
                }
            }
        }
        self.rows.clear();
        self.order.clear();
        Ok(())
    }
}

// A receiver per chunk also turns a panicking decoder into a disconnected
// result, rather than waiting forever for a missing slot on a shared channel.
type Job = (Chunk, mpsc::SyncSender<Result<Chunk>>);

fn guarded_decode<T>(decode: impl FnOnce() -> Result<T>) -> Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(decode))
        .map_err(|_| anyhow::anyhow!("export reader panicked"))?
}

#[test]
fn reader_panic_is_an_export_error() {
    assert!(guarded_decode::<Chunk>(|| panic!("injected decoder panic")).is_err());
}

#[test]
fn replay_width_follows_byte_pressure_and_ignores_stale_feedback() {
    let mut width = ChunkWidth::new();
    assert_eq!(width.rows, 32);
    assert_eq!(width.for_page(129, 8), 32);
    assert_eq!(width.for_page(128, 8), 16);
    let mut chunk = Chunk::default();
    chunk.encoded.resize(32, Some(0..1));
    chunk.bytes.resize(CHUNK_BYTES * 3 / 4, 0);
    width.observe(&chunk);
    assert_eq!(width.rows, 16);
    width.observe(&chunk);
    assert_eq!(width.rows, 16);
    chunk.encoded.truncate(16);
    chunk.bytes.clear();
    chunk.encoded[0] = None;
    width.observe(&chunk);
    assert_eq!(width.rows, 8);
    chunk.encoded.truncate(8);
    chunk.encoded[0] = Some(0..1);
    width.observe(&chunk);
    assert_eq!(width.rows, 16);
    assert_eq!(width.for_page(33, 4), 9);
    assert_eq!(width.for_page(3, 8), 4);
}

#[test]
fn readers_merge_only_contiguous_runs_in_output_order() {
    let mut chunk = Chunk {
        encoded: vec![Some(0..2), Some(2..4), None, Some(6..7), Some(4..6)],
        ..Chunk::default()
    };
    chunk.assemble();
    assert_eq!(chunk.output.len(), 4);
    assert!(matches!(&chunk.output[0], OutputPart::Bytes(run) if run == &(0..4)));
    assert!(matches!(&chunk.output[1], OutputPart::Stream(2)));
    assert!(matches!(&chunk.output[2], OutputPart::Bytes(run) if run == &(6..7)));
    assert!(matches!(&chunk.output[3], OutputPart::Bytes(run) if run == &(4..6)));
}

fn receive_chunk(
    pending: &mut VecDeque<mpsc::Receiver<Result<Chunk>>>,
    writer: &mut impl Write,
    root: &Path,
    binary_id: &str,
    written: &mut usize,
    count: usize,
    on_progress: &mut dyn FnMut(ExportProgress),
) -> Result<Chunk> {
    let mut chunk = pending
        .pop_front()
        .context("missing export chunk")?
        .recv()
        .context("receiving a decoded export chunk")??;
    let rows = chunk.rows.len();
    chunk.emit(writer, root, binary_id)?;
    *written += rows;
    if *written == count || (*written).is_multiple_of(MAX_SWEEP_PAGE_ENTRIES) {
        on_progress(ExportProgress {
            written: *written,
            candidate_count: count,
        });
    }
    Ok(chunk)
}

#[test]
fn pack_order_keeps_addresses_and_streaming_holes_in_output_order() -> Result<()> {
    let root = Path::new(".");
    let mut chunk = Chunk::default();
    let mut expected = Vec::new();
    for (slot, anchor) in [0, 1, 0, 1].into_iter().enumerate() {
        let row = SweepResult {
            address: slot as u64,
            status: SweepResultStatus::Unsupported,
            graph_status: None,
            graph_artifact_id: None,
            decompilation_status: None,
            decompilation_artifact_id: None,
            error: None,
            assumptions: None,
        };
        write_row(&mut expected, root, "", &row)?;
        chunk.push(anchor, row);
    }
    let mut chunk = chunk.decode(root, "")?;
    assert_eq!(chunk.order, [(0, 0), (0, 2), (1, 1), (1, 3)]);
    chunk.encoded[1] = None;
    chunk.assemble();
    let mut output = Vec::new();
    chunk.emit(&mut output, root, "")?;
    assert_eq!(output, expected);
    assert!(chunk.rows.is_empty() && chunk.order.is_empty());
    Ok(())
}

#[test]
fn replay_lookahead_bounds_total_buffer_budget() {
    for readers in 2..=MAX_READERS {
        let depth = replay_depth(4096, readers);
        assert!(depth >= 2 * readers);
        assert!(depth * CHUNK_BYTES <= (readers + 2) * (8 << 20));
        assert!(depth * ChunkWidth::new().rows <= (readers + 2) * 64);
        assert_eq!(replay_depth(128, readers), readers + 2);
    }
}

#[test]
fn oversized_rows_leave_small_followers_parallel_and_ordered() -> Result<()> {
    let root = Path::new(".");
    let mut chunk = Chunk::default();
    let mut expected = Vec::new();
    // Arbitrary metadata lengths exercise the byte limit without a store.
    for (slot, bytes) in [CHUNK_BYTES / 2, CHUNK_BYTES, CHUNK_BYTES, 1]
        .into_iter()
        .enumerate()
    {
        let row = SweepResult {
            address: slot as u64,
            status: SweepResultStatus::Unsupported,
            graph_status: None,
            graph_artifact_id: Some("f".repeat(bytes)),
            decompilation_status: None,
            decompilation_artifact_id: None,
            error: None,
            assumptions: None,
        };
        write_row(&mut expected, root, "", &row)?;
        chunk.push(slot, row);
    }
    let mut chunk = chunk.decode(root, "")?;
    assert!(matches!(
        chunk.encoded.as_slice(),
        [Some(_), None, None, Some(_)]
    ));
    assert!(chunk.bytes.capacity() <= CHUNK_BYTES);
    let mut output = Vec::new();
    chunk.emit(&mut output, root, "")?;
    assert_eq!(output, expected);
    Ok(())
}

#[test]
fn missing_decoder_stops_before_progress_or_output() {
    let (tx, rx) = mpsc::sync_channel(1);
    drop(tx);
    let mut pending = VecDeque::from([rx]);
    let mut output = Vec::new();
    let mut written = 0;
    assert!(
        receive_chunk(
            &mut pending,
            &mut output,
            Path::new("."),
            "",
            &mut written,
            1,
            &mut |_| panic!("progress on a failed chunk"),
        )
        .is_err()
    );
    assert_eq!(written, 0);
    assert!(output.is_empty());
}

#[test]
fn row_buffer_growth_stays_within_the_limit() {
    let mut bytes = vec![3; 40 * 1024];
    let mut full = false;
    let mut limit = Limited {
        bytes: &mut bytes,
        full: &mut full,
        limit: MAX_FRESH_TEXT_BYTES,
    };
    limit.write_all(&[1, 2]).unwrap();
    assert!(!full);
    assert!(bytes.capacity() <= MAX_FRESH_TEXT_BYTES);
}

#[test]
fn oversized_export_chunk_signals_streaming_without_a_partial_append() {
    let mut bytes = vec![3; CHUNK_BYTES - 1];
    let mut full = false;
    let mut limit = Limited {
        bytes: &mut bytes,
        full: &mut full,
        limit: CHUNK_BYTES,
    };
    assert!(limit.write_all(&[1, 2]).is_err());
    assert!(full);
    assert_eq!(bytes.len(), CHUNK_BYTES - 1);
    assert_eq!(bytes.last(), Some(&3));
}

// A rendezvous leaves at most one extra input page resident. If the writer
// fails, dropping its receiver releases a blocked producer before scope exit.
fn produce_pages<T>(
    count: usize,
    read: impl Fn(usize) -> Result<T>,
    pages: mpsc::SyncSender<Result<T>>,
) {
    for offset in (0..count).step_by(MAX_SWEEP_PAGE_ENTRIES) {
        let page = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(offset)))
            .unwrap_or_else(|_| Err(anyhow::anyhow!("export page reader panicked")));
        let failed = page.is_err();
        if pages.send(page).is_err() || failed {
            break;
        }
    }
}

#[test]
fn page_handoff_preserves_read_errors_and_stops_on_cancellation() -> Result<()> {
    let count = 3 * MAX_SWEEP_PAGE_ENTRIES;
    std::thread::scope(|scope| -> Result<()> {
        let (tx, rx) = mpsc::sync_channel(0);
        scope.spawn(move || {
            produce_pages(
                count,
                |offset| {
                    ensure!(offset == 0, "broken page");
                    Ok(offset)
                },
                tx,
            );
        });
        assert_eq!(rx.recv()??, 0);
        assert!(rx.recv()?.unwrap_err().to_string().contains("broken page"));
        assert!(rx.recv().is_err());
        Ok(())
    })?;

    let (tx, rx) = mpsc::sync_channel(0);
    drop(rx);
    let calls = std::cell::Cell::new(0);
    produce_pages(
        count,
        |offset| {
            calls.set(calls.get() + 1);
            Ok(offset)
        },
        tx,
    );
    assert_eq!(calls.get(), 1);
    Ok(())
}

fn write_sweep(
    writer: &mut impl Write,
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    workers: usize,
    on_progress: &mut dyn FnMut(ExportProgress),
) -> Result<usize> {
    // Each row's text is read from a batch container.
    let _containers = crate::batch_pack::HeldContainers::new(root, binary_id)?;
    let (directory, manifest) = open_sweep_page_manifest(root, binary_id, sweep_id)?;
    ensure!(
        matches!(
            manifest.discovery.status,
            DiscoveryStatus::Complete | DiscoveryStatus::Partial
        ),
        "cannot export sweep with {:?} discovery",
        manifest.discovery.status
    );
    let count = manifest.candidate_count();
    let results = directory.join("results");
    let index = manifest
        .has_batch_results()
        .then(|| {
            let _stage = crate::wall::enter(crate::wall::Stage::ResultIndex);
            sweep_results::scan_for_store(root, &results, count)
        })
        .transpose()?;
    let readers = if count < MAX_SWEEP_PAGE_ENTRIES {
        1
    } else {
        workers.clamp(1, MAX_READERS)
    };
    let placement = super::placement::Plan::new(readers);
    let read_page = |offset: usize| {
        read_sweep_entries(
            root,
            &directory,
            &manifest,
            &results,
            offset..(offset + MAX_SWEEP_PAGE_ENTRIES).min(count),
            index.as_ref(),
        )
    };
    // Keep the workers busy across page boundaries. A shared work queue
    // prevents a slow reader from also holding up its next assigned chunk.
    // The coordinator validates every page in order, then consumes results
    // in dispatch order with bounded lookahead. Only it writes the output.
    std::thread::scope(|scope| -> Result<()> {
        let (send, jobs) = mpsc::sync_channel::<Job>(replay_depth(count, readers));
        let jobs = Arc::new(Mutex::new(jobs));
        let mut started = 0;
        if readers > 1 {
            let shared = crate::batch_pack::ExportCache::new();
            for _ in 0..readers {
                let jobs = Arc::clone(&jobs);
                let cache = Arc::clone(&shared);
                let plan = &placement;
                let worker = std::thread::Builder::new().spawn_scoped(scope, move || {
                    let _pin = plan.enter();
                    crate::batch_pack::start_export_window(cache);
                    loop {
                        // Release the receiver lock before decoding.
                        let next = jobs.lock().expect("export queue poisoned").recv();
                        let Ok((chunk, done)) = next else {
                            break;
                        };
                        if done
                            .send(guarded_decode(|| chunk.decode(root, binary_id)))
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                if worker.is_err() {
                    break;
                }
                started += 1;
            }
        }
        drop(jobs);
        // Large replays can read and verify the next page while the readers
        // decompress the current one and the coordinator writes earlier rows.
        // Fall back to inline page reads if no extra thread is available.
        let prefetch = if started > 1 && count >= 2 * MAX_SWEEP_PAGE_ENTRIES {
            let (tx, rx) = mpsc::sync_channel(0);
            let read = &read_page;
            std::thread::Builder::new()
                .spawn_scoped(scope, move || produce_pages(count, read, tx))
                .ok()
                .map(|_| rx)
        } else {
            None
        };
        let depth = replay_depth(count, started);
        let mut width = ChunkWidth::new();
        let mut pending = VecDeque::with_capacity(depth);
        let mut written = 0;
        let mut chunk = Chunk::default();
        let mut previous = None;
        for offset in (0..count).step_by(MAX_SWEEP_PAGE_ENTRIES) {
            let end = (offset + MAX_SWEEP_PAGE_ENTRIES).min(count);
            let entries = match &prefetch {
                Some(rx) => rx.recv().context("receiving a verified export page")??,
                None => read_page(offset)?,
            };
            ensure!(entries.len() == end - offset, "incomplete sweep page");
            let page_len = entries.len();
            let mut width_limit = width.for_page(count - offset, started.max(1));
            for (slot, entry) in entries.into_iter().enumerate() {
                let address = entry.candidate.address;
                ensure!(
                    previous.is_none_or(|prior| prior < address),
                    "sweep addresses are not unique and ordered at {address:#x}"
                );
                previous = Some(address);
                let result = entry
                    .result
                    .with_context(|| format!("sweep result at {address:#x} is still pending"))?;
                if started == 0 {
                    let _timing = crate::wall::enter(crate::wall::Stage::Write);
                    write_row(writer, root, binary_id, &result)
                        .with_context(|| format!("exporting candidate {address:#x}"))?;
                    continue;
                }
                if pending.len() == depth {
                    chunk = receive_chunk(
                        &mut pending,
                        writer,
                        root,
                        binary_id,
                        &mut written,
                        count,
                        on_progress,
                    )?;
                    width.observe(&chunk);
                    width_limit = width.for_page(count - offset, started);
                }
                let candidate = offset + slot;
                let anchor = index
                    .as_ref()
                    .map_or(candidate, |idx| idx.batch_anchor(candidate));
                chunk.push(anchor, result);
                if chunk.rows.len() == width_limit || slot + 1 == page_len {
                    let (done, rx) = mpsc::sync_channel(1);
                    send.send((std::mem::take(&mut chunk), done))
                        .map_err(|_| anyhow::anyhow!("export reader exited"))?;
                    pending.push_back(rx);
                }
            }
            if started == 0 {
                written = end;
                on_progress(ExportProgress {
                    written,
                    candidate_count: count,
                });
            }
        }
        drop(send);
        while !pending.is_empty() {
            receive_chunk(
                &mut pending,
                writer,
                root,
                binary_id,
                &mut written,
                count,
                on_progress,
            )?;
        }
        ensure!(written == count, "incomplete pseudocode export");
        Ok(())
    })?;
    crate::io_stats::flush("sweep_export", count);
    Ok(count)
}

#[derive(Serialize)]
struct RowDetails<'a> {
    sweep_status: SweepResultStatus,
    graph_artifact_id: Option<&'a str>,
    #[serde(flatten)]
    text: Option<TextDetails<'a>>,
}

#[derive(Serialize)]
struct TextDetails<'a> {
    status: DecompilationStatus,
    // Match the coverage object exposed by MCP's JSON value serialization.
    coverage: ExportCoverage,
    line_count: usize,
    decompilation_artifact_id: &'a str,
    /// Counts of the library types the text prints (`decompile::library_types`).
    #[serde(skip_serializing_if = "Option::is_none")]
    library_types: Option<crate::decompile::library_types::TypeCounts>,
    /// The result the return-types layer dropped because every caller in the
    /// image ignores it (`return_uses`): the row says the value is missing
    /// from the text, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    return_value: Option<DroppedReturn>,
}

/// Serialize the fixed coverage object without allocating a map and ten
/// owned keys per candidate. serde_json::Value orders keys alphabetically
/// unless a consumer enables preserve_order elsewhere in the dependency graph.
struct ExportCoverage(Coverage);

impl Serialize for ExportCoverage {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        static INSERTION_ORDER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if *INSERTION_ORDER.get_or_init(|| {
            let mut map = serde_json::Map::new();
            map.insert("b".to_owned(), serde_json::Value::Null);
            map.insert("a".to_owned(), serde_json::Value::Null);
            map.keys().next().is_some_and(|first| first == "b")
        }) {
            return self.0.serialize(serializer);
        }
        // Exhaustive destructuring catches added fields at compile time.
        let Coverage {
            blocks,
            output_limited,
            recorded_instructions,
            rendered_exact,
            rendered_instructions,
            rendered_opaque,
            rendered_partial,
            stack_accesses,
            structured_diamonds,
            structured_loops,
        } = self.0;
        use serde::ser::SerializeStruct;
        let mut map = serializer.serialize_struct("Coverage", 10)?;
        map.serialize_field("blocks", &blocks)?;
        map.serialize_field("output_limited", &output_limited)?;
        map.serialize_field("recorded_instructions", &recorded_instructions)?;
        map.serialize_field("rendered_exact", &rendered_exact)?;
        map.serialize_field("rendered_instructions", &rendered_instructions)?;
        map.serialize_field("rendered_opaque", &rendered_opaque)?;
        map.serialize_field("rendered_partial", &rendered_partial)?;
        map.serialize_field("stack_accesses", &stack_accesses)?;
        map.serialize_field("structured_diamonds", &structured_diamonds)?;
        map.serialize_field("structured_loops", &structured_loops)?;
        map.end()
    }
}

/// The return-types layer's `void`, with the call sites that ignore the
/// result.
#[derive(Clone, Serialize)]
struct DroppedReturn {
    #[serde(rename = "type")]
    ty: String,
    source: String,
    dropped: bool,
    via: Vec<String>,
    note: String,
}

fn dropped_return(
    types: Option<&crate::decompile::library_types::LibraryTypes>,
) -> Option<DroppedReturn> {
    let returns = types?.returns.as_ref()?;
    (returns.source == "callers").then(|| DroppedReturn {
        ty: returns.ty.clone(),
        source: returns.source.clone(),
        dropped: true,
        via: returns.via.clone(),
        note: "every call in the image overwrites the result registers before reading them"
            .to_owned(),
    })
}

fn write_row(
    writer: &mut impl Write,
    root: &Path,
    binary_id: &str,
    result: &SweepResult,
) -> Result<()> {
    write_verified_row(writer, result, |pin, visit| {
        visit_pseudocode_lines(
            root,
            binary_id,
            result.address,
            pin,
            result.graph_artifact_id.as_deref(),
            visit,
        )
    })
}

pub(crate) fn write_capsule_row(
    writer: &mut impl Write,
    binary_id: &str,
    result: &SweepResult,
    located: Option<&crate::batch_pack::Located>,
) -> Result<()> {
    write_verified_row(writer, result, |pin, visit| {
        crate::decomp_store::visit_capsule_lines(
            located.context("capsule is missing a pinned semantic pack")?,
            binary_id,
            result.address,
            pin,
            result.graph_artifact_id.as_deref(),
            visit,
        )
    })
}

/// Combine short lines before feeding the streaming Base64 encoder. A
/// single long line can still stream without growing the scratch buffer.
fn encode_lines<T>(
    writer: &mut impl Write,
    load: impl FnOnce(&mut dyn FnMut(&str) -> Result<()>) -> Result<T>,
) -> Result<T> {
    let mut encoded = EncoderWriter::new(writer, &STANDARD);
    let mut pending = [0u8; 3072];
    let mut used = 0;
    let mut first = true;
    let artifact = load(&mut |line| {
        if !first {
            if used == pending.len() {
                encoded.write_all(&pending)?;
                used = 0;
            }
            pending[used] = b'\n';
            used += 1;
        }
        first = false;
        if line.len() > pending.len() - used {
            encoded.write_all(&pending[..used])?;
            used = 0;
        }
        if line.len() > pending.len() {
            encoded.write_all(line.as_bytes())?;
        } else {
            pending[used..used + line.len()].copy_from_slice(line.as_bytes());
            used += line.len();
        }
        Ok(())
    })?;
    encoded.write_all(&pending[..used])?;
    encoded.finish()?;
    Ok(artifact)
}

fn write_verified_row<'a>(
    writer: &mut impl Write,
    result: &'a SweepResult,
    load: impl FnOnce(&'a str, &mut dyn FnMut(&str) -> Result<()>) -> Result<SavedDecompilation>,
) -> Result<()> {
    write_row_fields(writer, result, |writer, pin| {
        let artifact = encode_lines(writer, |visit| load(pin, visit))?;
        Ok(TextDetails {
            status: artifact.status,
            coverage: ExportCoverage(artifact.coverage),
            line_count: artifact.line_count,
            decompilation_artifact_id: pin,
            library_types: artifact.library_types.as_ref().map(|types| types.counts),
            return_value: dropped_return(artifact.library_types.as_ref()),
        })
    })
}

fn write_fresh_row(writer: &mut impl Write, result: &SweepResult, text: &FreshText) -> Result<()> {
    if text.assembled.is_some() {
        ensure!(text.matches(result), "prepared export row changed");
        writer.write_all(
            text.body
                .as_deref()
                .context("missing assembled export row")?,
        )?;
        return Ok(());
    }
    write_row_fields(writer, result, |writer, pin| {
        let mut encoded = EncoderWriter::new(writer, &STANDARD);
        encoded.write_all(
            text.body
                .as_deref()
                .context("missing buffered export text")?,
        )?;
        encoded.finish()?;
        Ok(text.details(pin))
    })
}

fn write_row_fields<'a, W: Write>(
    writer: &mut W,
    result: &'a SweepResult,
    render: impl FnOnce(&mut W, &'a str) -> Result<TextDetails<'a>>,
) -> Result<()> {
    let status = result.status.suffix();
    write!(writer, "{:#x}\t{status}\t", result.address)?;
    let text = result
        .decompilation_artifact_id
        .as_deref()
        .map(|pin| render(writer, pin))
        .transpose()?;
    writer.write_all(b"\t")?;
    serde_json::to_writer(
        &mut *writer,
        &RowDetails {
            sweep_status: result.status,
            graph_artifact_id: result.graph_artifact_id.as_deref(),
            text,
        },
    )?;
    writeln!(writer)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings::fixtures::Scratch;

    #[test]
    fn compact_coverage_matches_mcp_json_bytes() -> Result<()> {
        let coverage = Coverage {
            blocks: 1,
            recorded_instructions: 2,
            rendered_instructions: 3,
            rendered_exact: 4,
            rendered_partial: 5,
            rendered_opaque: 6,
            structured_diamonds: 7,
            structured_loops: 8,
            stack_accesses: 9,
            output_limited: true,
        };
        let expected = serde_json::to_vec(&serde_json::to_value(&coverage)?)?;
        assert_eq!(serde_json::to_vec(&ExportCoverage(coverage))?, expected);
        Ok(())
    }

    #[test]
    fn coalesced_lines_preserve_empty_lines_and_base64_tails() -> Result<()> {
        use base64::Engine;
        for size in [0, 1, 2, 3070, 3071, 3072, 3073, 16_384] {
            let large = "a".repeat(size);
            let pieces = [large.as_str(), "", "é", "", large.as_str(), "z", ""];
            let mut actual = Vec::new();
            encode_lines(&mut actual, |visit| {
                for line in pieces {
                    visit(line)?;
                }
                Ok(())
            })?;
            assert_eq!(actual, STANDARD.encode(pieces.join("\n")).as_bytes());
        }
        Ok(())
    }

    #[test]
    fn fresh_text_capture_keeps_a_checked_pin_over_the_body_limit() {
        let artifact = SavedDecompilation {
            binary_id: "a".repeat(64),
            address: 0x1000,
            artifact_id: "b".repeat(64),
            graph_artifact_id: "c".repeat(64),
            store_version: 1,
            analyzer_version: String::new(),
            schema_version: 1,
            ir_schema_version: 1,
            ssa_schema_version: 1,
            status: DecompilationStatus::Complete,
            ir_status: crate::analysis::AnalysisStatus::Complete,
            ssa_status: crate::ssa::SsaStatus::Complete,
            boundary_confidence: crate::analysis::BoundaryConfidence::Verified,
            coverage: Coverage::default(),
            line_count: 2,
            unknown_count: 0,
            omitted_unknowns: 0,
            confidence: None,
            go_recovery_available: false,
            macho_cleanup_available: false,
            library_types: None,
        };
        let make_line = |text| SourceLine {
            text,
            source: None,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens: Vec::new(),
        };
        let mut lines = [make_line("x".repeat(64 * 1024 - 2)), make_line("y".into())];
        let used = Arc::new(AtomicUsize::new(WIDE_TEXT_BUDGET));
        let captured = FreshText::capture(&artifact, &lines, &used).expect("body at the limit");
        let body = captured.body.expect("body at the limit stays buffered");
        assert_eq!(body.len(), 64 * 1024);
        assert_eq!(&body[body.len() - 2..], b"\ny");

        lines[1].text.push('z');
        let captured =
            FreshText::capture(&artifact, &lines, &used).expect("oversized row keeps its pin");
        assert!(captured.body.is_none());
        assert!(!captured.is_buffered());
        assert_eq!(captured.address, artifact.address);
        assert_eq!(captured.artifact_id, artifact.artifact_id);
        assert_eq!(captured.graph_artifact_id, artifact.graph_artifact_id);
        assert_eq!(captured.status, artifact.status);
        assert_eq!(captured.line_count, artifact.line_count);

        // Exactly one wide row fits. A competing row falls back to its
        // checked pin, and discarding the first capture restores credit.
        let bytes = MAX_FRESH_TEXT_BYTES + 1;
        let used = Arc::new(AtomicUsize::new(WIDE_TEXT_BUDGET - bytes));
        let wide = FreshText::capture(&artifact, &lines, &used).unwrap();
        assert!(!wide.is_buffered());
        assert!(wide.body.as_ref().unwrap().ends_with(b"\nyz"));
        assert_eq!(used.load(Ordering::Relaxed), WIDE_TEXT_BUDGET);
        assert!(
            FreshText::capture(&artifact, &lines, &used)
                .unwrap()
                .body
                .is_none()
        );
        drop(wide);
        assert_eq!(used.load(Ordering::Relaxed), WIDE_TEXT_BUDGET - bytes);
        lines[0].text = "x".repeat(WIDE_TEXT_LIMIT);
        let empty = Arc::new(AtomicUsize::new(0));
        assert!(
            FreshText::capture(&artifact, &lines, &empty)
                .unwrap()
                .body
                .is_none()
        );
        assert_eq!(empty.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn spool_replays_rows_in_requested_order_and_cleans_up() -> Result<()> {
        let scratch = Scratch::new("export-spool-order");
        let output = scratch.0.join("export.tsv");
        let mut spool = PendingSpool::open(&output)?;
        let path = spool.path.clone();
        #[cfg(unix)]
        spool.file.as_mut().unwrap().seek(SeekFrom::Start(3))?;
        let second = spool.append(b"second\n")?;
        let first = spool.append(b"first\n")?;
        let mut sink = ExportSink::File(ExportFile::open(&output)?);
        spool.replay(&mut sink, &first)?;
        let scratch_address = spool.scratch.as_ptr();
        // Interleave writes and noncontiguous reads, including a row with
        // two full scratch buffers and a short final read.
        let third_bytes = vec![b'x'; 32 * 1024 + 11];
        let third = spool.append(&third_bytes)?;
        spool.replay(&mut sink, &second)?;
        spool.replay(&mut sink, &third)?;
        assert_eq!(scratch_address, spool.scratch.as_ptr());
        #[cfg(unix)]
        assert_eq!(spool.file.as_mut().unwrap().stream_position()?, 3);
        drop(spool);
        assert!(!path.try_exists()?);
        assert!(!output.try_exists()?);
        let ExportSink::File(file) = sink else {
            unreachable!()
        };
        assert!(file.publish(|| true)?);
        let mut expected = b"first\nsecond\n".to_vec();
        expected.extend_from_slice(&third_bytes);
        assert_eq!(fs::read(output)?, expected);
        Ok(())
    }

    /// The export's temporary file, later renamed into place, is owner-only
    /// as the spool is.
    #[cfg(unix)]
    #[test]
    fn export_temporary_is_owner_only() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new("export-mode");
        let output = scratch.0.join("export.tsv");
        let file = ExportFile::open(&output)?;
        let temporary = file.temporary.clone().unwrap();
        let mode = fs::metadata(&temporary)?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn parallel_spool_stops_at_gap_streams_wide_rows_and_rejects_damage() -> Result<()> {
        let scratch = Scratch::new("parallel-spool");
        let output = scratch.0.join("export.tsv");
        let mut spool = PendingSpool::open(&output)?;
        let mut pending = BTreeMap::new();
        let mut expected = Vec::new();
        // More jobs than slots, in reverse file order. Include a checked
        // row that exceeds the chunk budget and must restart on the writer.
        let checked = SweepResult {
            address: 512,
            status: SweepResultStatus::Unsupported,
            graph_status: None,
            graph_artifact_id: Some("a".repeat(SpoolChunk::LIMIT + 1)),
            decompilation_status: None,
            decompilation_artifact_id: None,
            error: None,
            assumptions: None,
        };
        let committed = Some((scratch.0.as_path(), "test"));
        for i in (0..1280).rev() {
            let data = format!("{i}\n").into_bytes();
            let row = match i {
                0 => PendingRow::Buffered(data),
                512 => PendingRow::Checked(Box::new(checked.clone())),
                _ => PendingRow::Spilled(spool.append_row(&data, Some(Sha256::digest(&data)))?),
            };
            pending.insert(i, row);
        }
        pending.insert(1281, PendingRow::Buffered(b"past gap".to_vec()));
        for i in 0..1280 {
            if i == 512 {
                write_row(&mut expected, &scratch.0, "test", &checked)?;
            } else {
                writeln!(expected, "{i}")?;
            }
        }
        let mut sink = ExportSink::File(ExportFile::open(&output)?);
        assert_eq!(
            spool.replay_prefix(&mut sink, &pending, 0, committed, 4)?,
            1280
        );
        let ExportSink::File(file) = sink else {
            unreachable!()
        };
        assert!(file.publish(|| true)?);
        assert_eq!(fs::read(&output)?, expected);

        // Offset zero belongs to the last spilled row. Earlier output is
        // still private when that verification fails.
        spool.file.as_ref().unwrap().write_all_at(b"!", 0)?;
        let damaged = scratch.0.join("damaged.tsv");
        let mut sink = ExportSink::File(ExportFile::open(&damaged)?);
        let error = spool
            .replay_prefix(&mut sink, &pending, 0, committed, 4)
            .unwrap_err();
        assert!(error.to_string().contains("failed SHA-256 verification"));
        drop(sink);
        assert!(!damaged.try_exists()?);
        Ok(())
    }

    #[test]
    fn spool_rejects_changed_row_bytes() -> Result<()> {
        let scratch = Scratch::new("export-spool-integrity");
        let output = scratch.0.join("export.tsv");
        let mut spool = PendingSpool::open(&output)?;
        spool.append(b"prefix\n")?;
        let row = spool.append(&vec![b'x'; 16 * 1024 + 1])?;
        let file = spool.file.as_mut().unwrap();
        file.seek(SeekFrom::Start(row.offset + row.bytes - 1))?;
        file.write_all(b"!")?;
        let mut sink = ExportSink::File(ExportFile::open(&output)?);
        let error = spool.replay(&mut sink, &row).unwrap_err();
        assert!(error.to_string().contains("failed SHA-256 verification"));
        drop(sink);
        assert!(!output.try_exists()?);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn export_and_spool_reject_inherited_read_acl_before_writing() -> Result<()> {
        use std::process::Command;

        let scratch = Scratch::new("export-acl-inherit");
        let output = scratch.0.join("export.tsv");
        let changed = Command::new("chmod")
            .arg("+a")
            .arg("_www allow read,file_inherit")
            .arg(&scratch.0)
            .output()?;
        ensure!(
            changed.status.success(),
            "{}",
            String::from_utf8_lossy(&changed.stderr)
        );
        assert!(ExportFile::open(&output).is_err());
        assert!(PendingSpool::open(&output).is_err());
        assert_eq!(fs::read_dir(&scratch.0)?.count(), 0);
        Ok(())
    }

    #[test]
    fn appended_bodies_preserve_prefix_and_padding() -> Result<()> {
        use base64::Engine;
        let raw = (0..=255).cycle().take(49152).collect::<Vec<u8>>();
        for size in (0..=195).chain([1023, 1024, 1025, 49150, 49151, 49152]) {
            let mut dst = b"0x42\tcomplete\t".to_vec();
            let mut expected = dst.clone();
            expected.extend_from_slice(STANDARD.encode(&raw[..size]).as_bytes());
            dst.reserve_exact(expected.len() - dst.len());
            let cap = dst.capacity();
            append_body(
                &raw[..size],
                &mut dst,
                expected.len() - b"0x42\tcomplete\t".len(),
            )?;
            assert_eq!(dst, expected);
            assert_eq!(dst.capacity(), cap);
        }
        let large = take_raw_row(MAX_FRESH_TEXT_BYTES + 1);
        assert!(large.is_empty() && large.capacity() > MAX_FRESH_TEXT_BYTES);
        Ok(())
    }

    #[test]
    fn direct_rows_match_streaming_at_padding_and_capacity_boundaries() -> Result<()> {
        for status in [SweepResultStatus::Complete, SweepResultStatus::Partial] {
            let result = SweepResult {
                address: u64::MAX,
                status,
                graph_status: None,
                graph_artifact_id: Some("c".repeat(64)),
                decompilation_status: Some(DecompilationStatus::Complete),
                decompilation_artifact_id: Some("b".repeat(64)),
                error: None,
                assumptions: None,
            };
            for size in [
                0,
                1,
                2,
                3,
                767,
                768,
                769,
                3072,
                4097,
                48_000,
                49_151,
                49_152,
                MAX_FRESH_TEXT_BYTES,
            ] {
                let raw: Vec<u8> = (0..size).map(|i| i as u8).collect();
                let mut text = FreshText {
                    wide: None,
                    artifact_id: "b".repeat(64),
                    graph_artifact_id: "c".repeat(64),
                    address: result.address,
                    status: DecompilationStatus::Complete,
                    coverage: Coverage::default(),
                    line_count: 1,
                    body: Some(raw.clone()),
                    assembled: None,
                    library_types: None,
                    return_value: None,
                };
                let mut expected = Vec::new();
                write_fresh_row(&mut expected, &result, &text)?;
                text.assemble(&result);
                if expected.len() <= MAX_FRESH_TEXT_BYTES {
                    assert_eq!(text.assembled, Some((status, Sha256::digest(&expected))));
                    assert!(text.body.as_ref().unwrap().capacity() <= MAX_FRESH_TEXT_BYTES);
                } else {
                    assert_eq!(text.assembled, None);
                    assert_eq!(text.body.as_ref(), Some(&raw));
                }
                assert_eq!(text.into_row(&result)?, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn a_dropped_return_reaches_the_sweep_row() {
        use crate::decompile::library_types::{LibraryTypes, TypedName};
        let returns = |source: &str| TypedName {
            name: "return".to_owned(),
            kind: "return".to_owned(),
            ty: "void".to_owned(),
            c_type: "void".to_owned(),
            source: source.to_owned(),
            via: vec!["0x1000".to_owned()],
            role: "test".to_owned(),
        };
        let types = LibraryTypes {
            basis: "inferred".to_owned(),
            returns: Some(returns("callers")),
            ..LibraryTypes::default()
        };
        let row = dropped_return(Some(&types)).expect("the dropped return");
        assert_eq!(row.ty, "void");
        assert_eq!(row.source, "callers");
        assert!(row.dropped);
        assert_eq!(row.via, ["0x1000"]);
        // A fresh sweep row carries it in the JSON details it writes.
        let result = SweepResult {
            address: 0x1000,
            status: SweepResultStatus::Partial,
            graph_status: None,
            graph_artifact_id: Some("c".repeat(64)),
            decompilation_status: Some(DecompilationStatus::Partial),
            decompilation_artifact_id: Some("b".repeat(64)),
            error: None,
            assumptions: None,
        };
        let text = FreshText {
            wide: None,
            artifact_id: "b".repeat(64),
            graph_artifact_id: "c".repeat(64),
            address: 0x1000,
            status: DecompilationStatus::Partial,
            coverage: Coverage::default(),
            line_count: 1,
            body: Some(b"void sub_1000() {}".to_vec()),
            assembled: None,
            library_types: None,
            return_value: dropped_return(Some(&types)),
        };
        let mut written = Vec::new();
        write_fresh_row(&mut written, &result, &text).expect("the fresh row");
        let mut prepared = text;
        let body = prepared.body.replace(vec![b'x'; MAX_FRESH_TEXT_BYTES]);
        prepared.assemble(&result);
        assert!(prepared.assembled.is_none());
        assert_eq!(prepared.body.as_ref().unwrap().len(), MAX_FRESH_TEXT_BYTES);
        prepared.body = body;
        prepared.assemble(&result);
        assert_eq!(
            prepared.assembled,
            Some((result.status, Sha256::digest(&written)))
        );
        let mut direct = Vec::new();
        write_fresh_row(&mut direct, &result, &prepared).unwrap();
        assert_eq!(direct, written);
        let mut changed = result.clone();
        changed.status = SweepResultStatus::Complete;
        assert!(write_fresh_row(&mut Vec::new(), &changed, &prepared).is_err());
        assert_eq!(prepared.into_row(&result).unwrap(), written);
        let written = String::from_utf8(written).expect("UTF-8 row");
        assert!(written.contains("\"return_value\""), "{written}");
        assert!(written.contains("\"dropped\":true"), "{written}");
        assert!(written.contains("\"via\":[\"0x1000\"]"), "{written}");
        // A return type another layer printed is no dropped result.
        let types = LibraryTypes {
            basis: "inferred".to_owned(),
            returns: Some(returns("built_in_table")),
            ..LibraryTypes::default()
        };
        assert!(dropped_return(Some(&types)).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn export_rejects_parent_rebinding_before_publication() -> Result<()> {
        let scratch = Scratch::new("export-parent-rebinding");
        let original = scratch.0.join("original");
        let moved = scratch.0.join("moved");
        fs::create_dir(&original)?;
        let output = original.join("export.tsv");
        let mut export = ExportFile::open(&output)?;
        export.writer().write_all(b"private analysis")?;
        fs::rename(&original, &moved)?;
        fs::create_dir(&original)?;
        assert!(export.publish(|| true).is_err());
        assert_eq!(fs::read_dir(&original)?.count(), 0);
        assert_eq!(fs::read_dir(&moved)?.count(), 0);
        Ok(())
    }
}

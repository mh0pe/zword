//! Project format selection and explicit, restartable batch migration.
//! No pack, marker or directory is changed by format discovery.
use super::*;
use crate::store::{self, trust};

const FORMAT: &str = ".zword-batch-format";
const PENDING: &str = ".zword-batch-migration";

fn checked_dir(root: &Path, parts: &[&str]) -> Result<PathBuf> {
    let path = store::store_directory(root, parts, false)?;
    ensure!(
        trust::owned_private(&fs::symlink_metadata(&path)?, false),
        "unsafe batch directory"
    );
    trust::admit_local_cached_directory(root, &path)?;
    Ok(path)
}

fn open_private(root: &Path, path: &Path) -> Result<File> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && !store::is_redirect(&meta) && trust::owned_private(&meta, false),
        "unsafe batch file"
    );
    let file = File::open(path)?;
    trust::admit_local_cached_file(root, path, &file)?;
    ensure!(
        file.metadata()?.is_file() && trust::owned_private(&file.metadata()?, false),
        "batch file changed"
    );
    Ok(file)
}

fn read_marker(root: &Path, path: &Path) -> Result<Option<[u8; 8]>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        result => {
            result?;
        }
    }
    let mut f = open_private(root, path)?;
    let mut bytes = [0; 8];
    ensure!(f.metadata()?.len() == 8, "invalid project format marker");
    f.read_exact(&mut bytes)?;
    ensure!(
        matches!(bytes, MAGIC_SHA256 | MAGIC_BLAKE3),
        "unknown project format marker"
    );
    Ok(Some(bytes))
}

fn label(magic: [u8; 8]) -> &'static str {
    match magic {
        MAGIC_BLAKE3 => "04",
        MAGIC_SHA256 => "03",
        _ => "02",
    }
}

fn require_complete(root: &Path, objects: &Path) -> Result<()> {
    if let Some(to) = read_marker(root, &objects.join(PENDING))? {
        bail!(
            "unfinished batch migration. Resume with zword migrate --to {} --store {}",
            label(to),
            root.display()
        );
    }
    Ok(())
}

// Cooperating Unix processes hold a shared directory lock for the lifetime
// of an open project. No lock file is created by an ordinary command.
#[cfg(unix)]
static LEASES: Mutex<Vec<(PathBuf, File)>> = Mutex::new(Vec::new());

pub(crate) fn reader_lease(root: &Path) -> Result<()> {
    if !root.join("objects").is_dir() || trust::origin(root) != trust::Origin::Local {
        return Ok(());
    }
    let objects = store::store_directory(root, &["objects"], false)?;
    #[cfg(unix)]
    {
        let mut leases = LEASES
            .lock()
            .map_err(|_| io::Error::other("project lease lock poisoned"))?;
        if !leases.iter().any(|(path, _)| path == root) {
            let dir = File::open(&objects)?;
            dir.try_lock_shared()
                .context("batch migration in progress or store locking unavailable")?;
            require_complete(root, &objects)?;
            leases.push((root.to_owned(), dir));
            return Ok(());
        }
    }
    require_complete(root, &objects)
}

fn visit_packs(
    root: &Path,
    objects: &Path,
    mut visit: impl FnMut(&str, &Path, ContainerName) -> Result<bool>,
) -> Result<()> {
    for shard in fs::read_dir(objects)? {
        let shard = shard?.file_name();
        let Some(shard) = shard.to_str() else {
            continue;
        };
        if shard.len() != 2 || !shard.bytes().all(|x| lowercase_hex_digit(x).is_some()) {
            continue;
        }
        let folder = checked_dir(root, &["objects", shard])?;
        for item in fs::read_dir(folder)? {
            let id = item?.file_name();
            let Some(id) = id.to_str() else { continue };
            if !id.starts_with(shard) || parse_digest(id).is_none() {
                continue;
            }
            let object = checked_dir(root, &["objects", shard, id])?;
            match fs::symlink_metadata(object.join(DIRECTORY)) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                meta => {
                    meta?;
                }
            }
            let dir = store::store_directory(root, &["objects", shard, id, DIRECTORY], false)?;
            let mut checked = false;
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                if let Some(name) = entry.file_name().to_str().and_then(ContainerName::parse) {
                    if !checked {
                        checked_dir(root, &["objects", shard, id, DIRECTORY])?;
                        checked = true;
                    }
                    if !visit(id, &dir, name)? {
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}

fn pack_magic(root: &Path, path: &Path) -> Result<[u8; 8]> {
    let mut file = open_private(root, path)?;
    file.seek(SeekFrom::End(-(FOOTER_BYTES as i64)))?;
    let mut magic = [0; 8];
    file.read_exact(&mut magic)?;
    ensure!(
        matches!(magic, MAGIC_CRC | MAGIC_SHA256 | MAGIC_BLAKE3),
        "unknown batch format"
    );
    Ok(magic)
}

fn selected(magic: [u8; 8]) -> Result<SectionDigest> {
    match magic {
        MAGIC_SHA256 | MAGIC_CRC => Ok(SectionDigest::Sha256),
        #[cfg(feature = "blake3-sections")]
        MAGIC_BLAKE3 => Ok(SectionDigest::Blake3),
        #[cfg(not(feature = "blake3-sections"))]
        MAGIC_BLAKE3 => Err(Blake3SectionsRequired.into()),
        _ => bail!("unknown batch format"),
    }
}

fn discover(root: &Path, objects: &Path) -> Result<SectionDigest> {
    if let Some(magic) = read_marker(root, &objects.join(FORMAT))? {
        return selected(magic);
    }
    // No marker on pre-versioned projects. Prefer their compatible writer
    // even when the first batch we see is the older read-only CRC layout.
    let mut found = None;
    visit_packs(root, objects, |_, dir, name| {
        let magic = pack_magic(root, &dir.join(&name.file_name))?;
        found = Some(magic);
        Ok(magic == MAGIC_BLAKE3)
    })?;
    found.map_or_else(|| Ok(SectionDigest::writing()), selected)
}

pub(super) fn writer_for(root: &Path) -> Result<SectionDigest> {
    if !root.join("objects").is_dir() {
        return Ok(SectionDigest::writing());
    }
    let objects = store::store_directory(root, &["objects"], false)?;
    require_complete(root, &objects)?;
    discover(root, &objects)
}

/// With a store, report its selected writer. Without one, report the new
/// project default. Both calls leave the store untouched.
pub fn hash_info(root: Option<&Path>) -> Result<serde_json::Value> {
    let digest = root.map_or_else(|| Ok(SectionDigest::writing()), writer_for)?;
    let mut info = crate::content_hash::info_with_writer(digest.magic() == MAGIC_BLAKE3);
    info["scope"] = if root.is_some() {
        "project"
    } else {
        "new_project"
    }
    .into();
    Ok(info)
}

// Write the complete marker under a private temporary name before publishing.
// Use no-replace for competing first writers. Only migrate may replace it.
fn set_marker(root: &Path, objects: &Path, key: &str, magic: [u8; 8], replace: bool) -> Result<()> {
    let path = objects.join(key);
    if let Some(value) = read_marker(root, &path)? {
        if value == magic {
            return Ok(());
        }
        ensure!(
            replace,
            "project already uses format {}. Run zword migrate to change it",
            label(value)
        );
    }
    let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let temp = objects.join(format!(".batch-{}-{now}-{serial}.tmp", std::process::id()));
    let mut file = store::create_private_store_file(&temp)?;
    let result = (|| -> Result<()> {
        file.write_all(&magic)?;
        file.sync_all()?;
        drop(file);
        if replace {
            fs::rename(&temp, &path)?;
        } else if let Err(e) = store::publish_new(&temp, &path) {
            if e.kind() != ErrorKind::AlreadyExists || read_marker(root, &path)? != Some(magic) {
                return Err(e.into());
            }
        }
        store::sync_directory(objects)
    })();
    let _ = fs::remove_file(temp);
    result
}

pub(super) fn pin_writer(root: &Path, digest: SectionDigest) -> Result<()> {
    if trust::origin(root) != trust::Origin::Local {
        return Ok(());
    }
    let objects = checked_dir(root, &["objects"])?;
    require_complete(root, &objects)?;
    set_marker(root, &objects, FORMAT, digest.magic(), false)
}

fn same_bytes(root: &Path, a: &Path, b: &Path) -> Result<bool> {
    let mut left = open_private(root, a)?;
    let mut right = open_private(root, b)?;
    let mut n = left.metadata()?.len();
    if n != right.metadata()?.len() {
        return Ok(false);
    }
    let mut x = vec![0; SEGMENT_BYTES];
    let mut y = vec![0; SEGMENT_BYTES];
    while n != 0 {
        let step = n.min(SEGMENT_BYTES as u64) as usize;
        left.read_exact(&mut x[..step])?;
        right.read_exact(&mut y[..step])?;
        if x[..step] != y[..step] {
            return Ok(false);
        }
        n -= step as u64;
    }
    Ok(true)
}

/// Verify all active input containers before changing any. Publish a journal
/// before the first conversion and clear it only after the format is durable.
/// If interrupted, rerunning this direction safely resumes mixed layouts.
pub fn migrate(root: &Path, to: &str, dry_run: bool) -> Result<serde_json::Value> {
    let target = match to {
        "03" => SectionDigest::Sha256,
        "04" => selected(MAGIC_BLAKE3)?,
        _ => bail!("expected 03 or 04"),
    };
    trust::admit_location(root)?;
    let meta = fs::symlink_metadata(root)?;
    ensure!(
        meta.is_dir()
            && !store::is_redirect(&meta)
            && trust::owned_private(&meta, false)
            && trust::origin(root) == trust::Origin::Local,
        "migration requires an ordinary local project owned by this installation"
    );
    #[cfg(zword_linux)]
    ensure!(
        crate::capsule::bootstrap::probe(root)?.is_none(),
        "bootstrap migration is unsupported"
    );
    ensure!(
        crate::capsule::probe_store(root)?.is_none(),
        "cannot migrate a packed store"
    );
    let objects = checked_dir(root, &["objects"])?;
    #[cfg(unix)]
    let _lease = {
        let dir = File::open(&objects)?;
        dir.try_lock()
            .context("project busy. Close all readers and writers before migration")?;
        dir
    };
    #[cfg(not(unix))]
    let _lease = if dry_run {
        None
    } else {
        let path = objects.join(".zword-batch.lock");
        if !path.try_exists()? {
            store::create_private_store_file(&path)?;
        }
        let file = open_private(root, &path)?;
        file.try_lock()
            .context("project migration already running")?;
        Some(file)
    };
    let pending = read_marker(root, &objects.join(PENDING))?;
    ensure!(
        pending.is_none_or(|magic| magic == target.magic()),
        "resume the pending migration before changing direction"
    );
    let from = discover(root, &objects)?;
    let mut plan = Vec::new();
    let mut legacy = 0usize;
    let mut bytes = 0u64;
    visit_packs(root, &objects, |id, dir, name| {
        let path = dir.join(&name.file_name);
        let magic = pack_magic(root, &path)?;
        let index = ContainerIndex::load(&path)?;
        index.verify_sections()?;
        if magic == MAGIC_CRC {
            legacy += 1;
            return Ok(true);
        }
        if magic == target.magic() {
            return Ok(true);
        }
        let backup = path.with_extension(if magic == MAGIC_SHA256 {
            "zwb.v3"
        } else {
            "zwb.v4"
        });
        if backup.try_exists()? {
            ensure!(
                same_bytes(root, &path, &backup)?,
                "conflicting backup at {}",
                backup.display()
            );
        }
        bytes = bytes
            .checked_add(fs::metadata(&path)?.len())
            .context("migration size overflow")?;
        plan.push((id.to_owned(), dir.to_owned(), name, backup));
        Ok(true)
    })?;
    let count = plan.len();
    if !dry_run
        && (count != 0
            || from.magic() != target.magic()
            || pending.is_some()
            || !objects.join(FORMAT).exists())
    {
        set_marker(root, &objects, PENDING, target.magic(), false)?;
        for (id, dir, name, backup) in plan {
            convert_one(root, &id, &dir, name, &backup, target)?;
        }
        set_marker(root, &objects, FORMAT, target.magic(), true)?;
        fs::remove_file(objects.join(PENDING))?;
        store::sync_directory(&objects)?;
    }
    Ok(
        serde_json::json!({"from":label(from.magic()),"to":to,"dry_run":dry_run,"planned":count,"migrated":if dry_run{0}else{count},"legacy_crc_retained":legacy,"input_bytes":bytes}),
    )
}

fn convert_one(
    root: &Path,
    id: &str,
    dir: &Path,
    name: ContainerName,
    backup: &Path,
    target: SectionDigest,
) -> Result<()> {
    let path = dir.join(&name.file_name);
    let mut source = open_private(root, &path)?;
    let size = source.metadata()?.len();
    let old_digest = name.digest;
    let (first, last) = (name.first, name.last);
    let index = ContainerIndex::load_reader(&path, name, &mut source, size)?;
    // Retain the original serialized entries and their artifact pins.
    let tail_size = usize::try_from(index.index_bytes)? + FOOTER_BYTES;
    let mut tail = vec![0; tail_size];
    source.seek(SeekFrom::End(-(tail_size as i64)))?;
    source.read_exact(&mut tail)?;
    let end = tail_size - FOOTER_BYTES;
    ensure!(
        FastSha256::digest(&tail) == old_digest
            && matches!(&tail[end..end + 8], b"ZWDBAT03" | b"ZWDBAT04"),
        "batch index changed"
    );
    let mut writer = BatchWriter::with_digest(root, id, target)?;
    writer.open_staging()?;
    let stage = writer.file.as_mut().context("no staging file")?;
    source.rewind()?;
    let mut bytes = Vec::new();
    for (i, segment) in index.segments.iter().enumerate() {
        bytes.resize(segment.section.stored_len(), 0);
        source.read_exact(&mut bytes)?;
        segment.section.verify(&bytes)?;
        stage.write_all(&bytes)?;
        // Two counts, then column and stored/raw lengths in each row.
        let at = 8 + i * ROW_BYTES + 1 + 4 + 4;
        let check = match target.check(&bytes) {
            Check::Sha256(digest) => digest,
            #[cfg(feature = "blake3-sections")]
            Check::Blake3(digest) => digest,
            Check::Crc32(_) => bail!("CRC writing is unsupported"),
        };
        tail[at..at + 32].copy_from_slice(&check);
    }
    tail[end..end + 8].copy_from_slice(&target.magic());
    stage.write_all(&tail)?;
    stage.flush()?;
    let dest = dir.join(container_name(first, last, &FastSha256::digest(&tail)));
    writer.destination = Some(dest.clone());
    writer.state = WriterState::Sealed;
    writer.publish_sealed(false)?;
    ContainerIndex::load(&dest)?.verify_sections()?;
    drop(source);
    release_container(&path);
    // No replacement of existing backups. A previous round trip may have
    // left an exact copy under this name.
    match store::publish_new(&path, backup) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            ensure!(same_bytes(root, &path, backup)?, "conflicting batch backup")
        }
        Err(e) => return Err(e.into()),
    }
    store::sync_directory(dir)?;
    if path.try_exists()? {
        ensure!(
            same_bytes(root, &path, backup)?,
            "backup differs from source"
        );
        fs::remove_file(&path)?;
        store::sync_directory(dir)?;
    }
    forget_listing(dir);
    Ok(())
}

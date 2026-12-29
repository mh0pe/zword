//! Optional Linux backend for private, new TSV files only. No SQPOLL,
//! registered memory, fixed files, elevated privileges or shared cursors.
use io_uring::{IoUring, opcode, types};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

const DEPTH: usize = 4;
const BLOCK: usize = 128 << 10;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Auto,
    Required,
    Sync,
}
impl Mode {
    pub(super) fn current() -> io::Result<Self> {
        match std::env::var("ZWORD_EXPORT_IO").as_deref() {
            Ok("auto") | Err(std::env::VarError::NotPresent) => Ok(Self::Auto),
            Ok("sync") => Ok(Self::Sync),
            Ok("required") => Ok(Self::Required),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ZWORD_EXPORT_IO must be auto, sync or required",
            )),
        }
    }
}

#[derive(Default)]
struct Slot {
    // A submitted Vec is never changed, reused or freed before its CQE.
    bytes: Vec<u8>,
    offset: u64,
    ticket: Option<u64>,
}

static BROKEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl Drop for Slot {
    fn drop(&mut self) {
        // Only a lost transport or an unwind can leave an ambiguous
        // ticket. Keep the kernel's allocation alive and disable further
        // rings in this process. No export with such a ticket is linked.
        if self.ticket.is_some() {
            BROKEN.store(true, std::sync::atomic::Ordering::Relaxed);
            std::mem::forget(std::mem::take(&mut self.bytes));
        }
    }
}

struct Queue {
    poisoned: bool,
    ring: IoUring,
    slots: [Slot; DEPTH],
    next: u64,
}

impl Queue {
    fn open() -> io::Result<Self> {
        if BROKEN.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(io::Error::other(
                "export ring disabled after transport failure",
            ));
        }
        Ok(Self {
            poisoned: false,
            ring: IoUring::new(DEPTH as u32)?,
            slots: Default::default(),
            next: 0,
        })
    }

    fn free(&self) -> Option<usize> {
        self.slots.iter().position(|slot| slot.ticket.is_none())
    }

    #[allow(unsafe_code)]
    fn enqueue(&mut self, file: &File, index: usize, offset: u64, data: &[u8]) -> io::Result<()> {
        let slot = &mut self.slots[index];
        assert!(slot.ticket.is_none() && !data.is_empty() && data.len() <= BLOCK);
        let ticket = self.next;
        self.next = ticket
            .checked_add(1)
            .ok_or_else(|| io::Error::other("export ticket overflow"))?;
        slot.bytes.clear();
        slot.bytes.extend_from_slice(data);
        slot.offset = offset;
        let entry = opcode::Write::new(
            types::Fd(file.as_raw_fd()),
            slot.bytes.as_ptr(),
            data.len() as u32,
        )
        .offset(offset)
        .build()
        .user_data(ticket);
        self.poisoned = true;
        slot.ticket = Some(ticket);
        // SAFETY: Writer owns the File until Queue has been dropped. The
        // kernel only reads the initialized Vec allocation, whose address
        // does not change when the slot moves. A live ticket excludes all
        // mutation and reuse until that specific write completes. Drop
        // preserves outstanding allocations even on a broken ring.
        if unsafe { self.ring.submission().push(&entry) }.is_err() {
            slot.ticket = None;
            self.poisoned = false;
            return Err(io::Error::other("export submission queue full"));
        }
        loop {
            match self.ring.submit() {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => {
                    result?;
                    self.poisoned = false;
                    return Ok(());
                }
            }
        }
    }

    fn pending(&self) -> bool {
        self.slots.iter().any(|s| s.ticket.is_some())
    }

    fn take(&mut self) -> io::Result<(&Slot, i32)> {
        self.poisoned = true;
        let entry = loop {
            if let Some(cqe) = self.ring.completion().next() {
                break cqe;
            }
            match self.ring.submit_and_wait(1) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => {
                    result?;
                }
            }
        };
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.ticket == Some(entry.user_data()))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "unexpected export completion")
            })?;
        slot.ticket = None;
        self.poisoned = false;
        Ok((slot, entry.result()))
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        // A caller can abandon an unpublished export after an error.
        // A transport error or an unmatched CQE makes waiting unsafe:
        // the missing completion may never arrive.
        while !self.poisoned && self.pending() {
            if self.take().is_err() {
                break;
            }
        }
    }
}

// Only a definitive per-request rejection permits a synchronous retry.
// Never guess whether a submission lost by the transport reached disk.
fn finish_range(
    file: &File,
    offset: u64,
    data: &[u8],
    result: i32,
    required: bool,
) -> io::Result<bool> {
    if result < 0 {
        let errno = result.saturating_neg();
        if !required
            && matches!(
                errno,
                libc::EOPNOTSUPP | libc::ENOSYS | libc::EPERM | libc::EINVAL
            )
        {
            file.write_all_at(data, offset)?;
            return Ok(false);
        }
        if errno != libc::EINTR {
            return Err(io::Error::from_raw_os_error(errno));
        }
    }
    if result == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    let done = result.max(0) as usize;
    if done > data.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if done < data.len() {
        file.write_all_at(&data[done..], offset + done as u64)?;
    }
    Ok(true)
}

pub(super) struct Writer {
    // Drop the queue before closing the descriptor.
    queue: Option<Box<Queue>>,
    file: File,
    position: u64,
    mode: Mode,
    failed: bool,
}

impl Writer {
    pub(super) fn new(file: File, mode: Mode) -> io::Result<Self> {
        let queue = match mode {
            Mode::Sync => None,
            Mode::Auto => Queue::open().ok().map(Box::new),
            Mode::Required => Some(Box::new(Queue::open()?)),
        };
        Ok(Self {
            file,
            queue,
            position: 0,
            mode,
            failed: false,
        })
    }
    fn complete(&mut self) -> io::Result<()> {
        let _timing = crate::wall::enter(crate::wall::Stage::ExportWait);
        let (slot, result) = self.queue.as_mut().unwrap().take()?;
        if !finish_range(
            &self.file,
            slot.offset,
            &slot.bytes,
            result,
            self.mode == Mode::Required,
        )? {
            self.mode = Mode::Sync;
        }
        Ok(())
    }
    fn append(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other("failed export writer"));
        }
        if data.is_empty() {
            return Ok(0);
        }
        if self.mode != Mode::Sync && self.queue.as_ref().is_some_and(|q| q.free().is_none()) {
            self.complete()?;
        }
        let n = if let Some(queue) = self.queue.as_mut()
            && self.mode != Mode::Sync
        {
            let n = data.len().min(BLOCK);
            let slot = queue
                .free()
                .ok_or_else(|| io::Error::other("missing export credit"))?;
            queue.enqueue(&self.file, slot, self.position, &data[..n])?;
            n
        } else {
            self.file.write_all_at(data, self.position)?;
            data.len()
        };
        self.position = self
            .position
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("export too large"))?;
        Ok(n)
    }
    pub(super) fn finish(mut self) -> io::Result<File> {
        self.flush()?;
        drop(self.queue.take());
        Ok(self.file)
    }
}

impl Write for Writer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let r = self.append(data);
        self.failed |= r.is_err();
        r
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("failed export writer"));
        }
        while self.queue.as_ref().is_some_and(|q| q.pending()) {
            if let Err(e) = self.complete() {
                self.failed = true;
                return Err(e);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "uring_tests.rs"]
mod tests;

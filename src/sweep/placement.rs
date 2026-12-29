//! Choose distinct physical cores first. Explicit worker counts still win.
//! Only new pool threads change their own affinity. Failure leaves scheduling
//! to the OS, including when the CPU mask is too large for cpu_set_t.
#[cfg(any(test, target_os = "linux"))]
use std::collections::BTreeMap;

#[cfg(any(test, target_os = "linux"))]
fn order(cpus: impl IntoIterator<Item = (usize, u32, u32)>) -> (usize, Vec<usize>) {
    let mut by_core = BTreeMap::<(u32, u32), Vec<usize>>::new();
    for (cpu, socket, core) in cpus {
        by_core.entry((socket, core)).or_default().push(cpu);
    }
    let mut lanes = Vec::new();
    for level in 0..by_core.values().map(Vec::len).max().unwrap_or_default() {
        lanes.extend(by_core.values().filter_map(|v| v.get(level).copied()));
    }
    (by_core.len(), lanes)
}

#[cfg(target_os = "linux")]
fn topology() -> Option<(usize, Vec<usize>)> {
    let mask = affinity::current()?;
    let mut cpus = Vec::new();
    for cpu in 0..libc::CPU_SETSIZE as usize {
        if !affinity::contains(&mask, cpu) {
            continue;
        }
        let field = |key: &str| -> Option<u32> {
            std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{cpu}/topology/{key}"))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        cpus.push((cpu, field("physical_package_id")?, field("core_id")?));
    }
    if cpus.is_empty() {
        return None;
    }
    Some(order(cpus))
}

#[cfg(not(target_os = "linux"))]
fn topology() -> Option<(usize, Vec<usize>)> {
    None
}

#[cfg(target_os = "linux")]
fn enabled() -> bool {
    std::env::var_os("ZWORD_CPU_PLACEMENT").is_none_or(|v| v == "cores" || v == "physical")
}

fn count(available: usize, cores: Option<usize>) -> usize {
    let budget = available.saturating_sub(1).max(1);
    cores.map_or(budget, |n| budget.min(n.max(1)))
}

pub(super) fn automatic(available: usize) -> usize {
    // SMT increased first-export throughput on the benchmark guest. Only
    // cap the automatic count when the caller explicitly requests it.
    let cores = if available > 2
        && std::env::var_os("ZWORD_CPU_PLACEMENT").is_some_and(|v| v == "physical")
    {
        topology().map(|(physical, _)| physical)
    } else {
        None
    };
    count(available, cores)
}

pub(super) struct Plan {
    #[cfg(target_os = "linux")]
    lanes: Vec<usize>,
    #[cfg(target_os = "linux")]
    next: std::sync::atomic::AtomicUsize,
}

impl Plan {
    pub(super) fn new(workers: usize) -> Self {
        #[cfg(target_os = "linux")]
        {
            let lanes = if workers > 1 && enabled() {
                topology()
                    .filter(|(_, cpus)| cpus.len() >= workers)
                    .map(|(_, cpus)| cpus)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            Self {
                lanes,
                next: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = workers;
            Self {}
        }
    }

    // Called only at entry to short-lived, dedicated pool threads. On exit
    // these threads terminate rather than being returned to another pool.
    pub(super) fn enter(&self) -> bool {
        #[cfg(target_os = "linux")]
        if !self.lanes.is_empty() {
            // A replacement can start while its predecessor is still alive.
            // Exhaust the placement list once, then let the OS place it.
            let i = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return self.lanes.get(i).is_some_and(|&cpu| affinity::pin(cpu));
        }
        false
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod affinity {
    use libc::cpu_set_t;
    pub(super) fn current() -> Option<cpu_set_t> {
        // SAFETY: cpu_set_t is a bitset. All zero is an empty set.
        let mut mask: cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: the writable mask covers exactly the advertised size.
        let r = unsafe { libc::sched_getaffinity(0, size_of::<cpu_set_t>(), &mut mask) };
        (r == 0).then_some(mask)
    }
    pub(super) fn contains(mask: &cpu_set_t, cpu: usize) -> bool {
        if cpu >= libc::CPU_SETSIZE as usize {
            return false;
        }
        // SAFETY: cpu is within bounds of the initialized bitset.
        unsafe { libc::CPU_ISSET(cpu, mask) }
    }
    pub(super) fn pin(cpu: usize) -> bool {
        let Some(mut mask) = current() else {
            return false;
        };
        if !contains(&mask, cpu) {
            return false;
        }
        // SAFETY: mask is a writable bitset of exactly cpu_set_t size.
        unsafe { libc::CPU_ZERO(&mut mask) };
        // SAFETY: contains verified cpu is in the allowed, in-bounds set.
        unsafe { libc::CPU_SET(cpu, &mut mask) };
        // SAFETY: pid 0 affects this thread only. The pointer is valid for
        // the entire call and the kernel receives the exact bitset size.
        unsafe { libc::sched_setaffinity(0, size_of::<cpu_set_t>(), &mask) == 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn physical_before_siblings_handles_sparse_and_two_socket_masks() {
        assert_eq!(
            order([(0, 0, 0), (3, 0, 0), (5, 0, 7), (6, 1, 0), (7, 1, 0)]),
            (3, vec![0, 5, 6, 3, 7])
        );
        assert_eq!(order([]), (0, Vec::new()));
    }
    #[test]
    fn respect_coordinator_quota_and_fallback() {
        assert_eq!(count(8, Some(4)), 4);
        assert_eq!(count(8, None), 7);
        assert_eq!(count(3, Some(40)), 2);
        assert_eq!(count(1, Some(1)), 1);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn pinning_a_worker_does_not_narrow_the_caller() {
        let allowed = || {
            affinity::current().map(|mask| {
                (0..libc::CPU_SETSIZE as usize)
                    .filter(|&i| affinity::contains(&mask, i))
                    .collect::<Vec<_>>()
            })
        };
        let initial = allowed();
        if let Some(ref list) = initial
            && !list.is_empty()
        {
            let first = list[0];
            std::thread::spawn(move || {
                if affinity::pin(first) {
                    assert_eq!(allowed(), Some(vec![first]));
                }
                assert!(!affinity::pin(libc::CPU_SETSIZE as usize));
            })
            .join()
            .unwrap();
        }
        assert_eq!(initial, allowed());
    }
}

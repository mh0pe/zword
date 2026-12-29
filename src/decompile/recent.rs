//! A map that keeps what was used last, bounded by the bytes of its values.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};

/// Values worked out from the bytes of an image, for all threads that ask.
/// What is dropped is worked out again, so no answer depends on what is held.
pub(crate) struct Recent<K, V> {
    /// The bytes one of the two parts may hold.
    half: usize,
    parts: Mutex<Parts<K, V>>,
}

type Generation<K, V> = HashMap<K, (Arc<V>, usize)>;
type Retired<K, V> = (Option<Generation<K, V>>, Option<Arc<V>>);

/// New values go to `young`. When it is full it becomes `old`, and what was
/// not used since the last time goes.
struct Parts<K, V> {
    young: Generation<K, V>,
    old: Generation<K, V>,
    /// The bytes in `young`.
    held: usize,
}

impl<K: Eq + Hash, V> Recent<K, V> {
    /// Holds values of up to `bytes` together.
    pub(crate) fn new(bytes: usize) -> Self {
        Self {
            half: bytes / 2,
            parts: Mutex::new(Parts {
                young: HashMap::new(),
                old: HashMap::new(),
                held: 0,
            }),
        }
    }

    fn parts(&self) -> MutexGuard<'_, Parts<K, V>> {
        self.parts.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn get(&self, key: &K) -> Option<Arc<V>> {
        let mut parts = self.parts();
        if let Some((value, _)) = parts.young.get(key) {
            return Some(value.clone());
        }
        let (key, (value, bytes)) = parts.old.remove_entry(key)?;
        let retired = parts.put(self.half, key, value.clone(), bytes);
        drop(parts);
        drop(retired);
        Some(value)
    }

    /// Keeps `value`, which takes `bytes`, unless it is larger than a part.
    pub(crate) fn insert(&self, key: K, value: Arc<V>, bytes: usize) {
        if bytes <= self.half {
            let retired = self.parts().put(self.half, key, value, bytes);
            drop(retired);
        }
    }
}

impl<K: Eq + Hash, V> Parts<K, V> {
    // Return the displaced values so a graph and all of its IR nodes
    // are freed after releasing this part's lock, including on promotion.
    fn put(&mut self, half: usize, key: K, value: Arc<V>, bytes: usize) -> Retired<K, V> {
        let retired = if self.held + bytes > half {
            self.held = 0;
            Some(std::mem::replace(
                &mut self.old,
                std::mem::take(&mut self.young),
            ))
        } else {
            None
        };
        // Two threads can have worked out the same value.
        let before = self.young.insert(key, (value, bytes));
        self.held += bytes;
        self.held -= before.as_ref().map_or(0, |(_, bytes)| *bytes);
        (retired, before.map(|(value, _)| value))
    }
}

/// Bounded coordination for identical cold reads on a shared sweep reader.
/// Results live only in the normal checked caches. Hash collisions, nested
/// reads, a slow owner or an abandoned worker fall back to independent work.
pub(super) struct SharedReads<K> {
    slots: Box<[Slot<K>]>,
    placement: std::hash::RandomState,
}

struct Slot<K> {
    /// Only notify when somebody joined the active read.
    key: Mutex<Option<(K, bool)>>,
    done: std::sync::Condvar,
}

thread_local! {
    // One flag for every kind of read. An owner never waits for another
    // owner, including through a different cache or a recursive signature.
    static OWNS_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct Owner<'a, K>(&'a Slot<K>);

impl<K> Drop for Owner<'_, K> {
    fn drop(&mut self) {
        let active = self.0.key.lock().unwrap_or_else(|e| e.into_inner()).take();
        OWNS_READ.set(false);
        if let Some((_, true)) = active {
            self.0.done.notify_all();
        }
    }
}

impl<K: Copy + Eq + Hash> SharedReads<K> {
    pub(super) fn new() -> Self {
        Self {
            slots: (0..128)
                .map(|_| Slot {
                    key: Mutex::new(None),
                    done: std::sync::Condvar::new(),
                })
                .collect(),
            placement: std::hash::RandomState::new(),
        }
    }

    /// A cache may contain a negative answer, so the outer Option only
    /// denotes whether the lookup hit. No lock spans either callback.
    pub(super) fn read<T>(
        shared: Option<&Self>,
        key: K,
        cached: impl Fn() -> Option<T>,
        compute: impl FnOnce() -> T,
    ) -> T {
        Self::read_for(
            shared,
            key,
            cached,
            compute,
            std::time::Duration::from_millis(2),
        )
    }

    fn read_for<T>(
        shared: Option<&Self>,
        key: K,
        cached: impl Fn() -> Option<T>,
        compute: impl FnOnce() -> T,
        wait: std::time::Duration,
    ) -> T {
        use std::hash::BuildHasher;
        if let Some(answer) = cached() {
            return answer;
        }
        let Some(shared) = shared.filter(|_| !OWNS_READ.get()) else {
            return compute();
        };
        let slot = &shared.slots[shared.placement.hash_one(key) as usize % shared.slots.len()];
        let mut active = slot.key.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((other, waiting)) = active.as_mut() {
            if *other != key || super::cancel::requested() {
                drop(active);
                return compute();
            }
            *waiting = true;
            // Never let a lost worker stall another candidate indefinitely.
            let (active, _) = slot
                .done
                .wait_timeout_while(active, wait, |current| *current == Some((key, true)))
                .unwrap_or_else(|e| e.into_inner());
            drop(active);
            return cached().unwrap_or_else(compute);
        }
        *active = Some((key, false));
        drop(active);
        OWNS_READ.set(true);
        let _owner = Owner(slot);
        // Another worker may have published since the first lookup.
        cached().unwrap_or_else(compute)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_readers_share_checked_negative_answers() {
        use std::hash::BuildHasher;
        use std::sync::OnceLock;

        let shared = SharedReads::new();
        let key = 7u64;
        let slot = &shared.slots[shared.placement.hash_one(key) as usize % shared.slots.len()];
        let answer = OnceLock::<Option<u64>>::new();
        let cached = || answer.get().copied();
        std::thread::scope(|scope| {
            let first = SharedReads::read(Some(&shared), key, cached, || {
                scope.spawn(|| {
                    let second = SharedReads::read_for(
                        Some(&shared),
                        key,
                        cached,
                        || panic!("duplicate work"),
                        std::time::Duration::from_secs(10),
                    );
                    assert_eq!(second, None);
                });
                let start = std::time::Instant::now();
                while *slot.key.lock().unwrap() != Some((key, true)) {
                    assert!(start.elapsed().as_secs() < 5);
                    std::thread::yield_now();
                }
                answer.set(None).unwrap();
                None
            });
            assert_eq!(first, None);
        });
        assert!(slot.key.lock().unwrap().is_none());
    }

    #[test]
    fn recursive_and_timed_out_reads_never_depend_on_a_pending_result() {
        let shared = SharedReads::new();
        let other = SharedReads::new();
        let miss = || None::<u64>;
        let answer = SharedReads::read(Some(&shared), 1u64, miss, || {
            assert!(OWNS_READ.get());
            for reads in [&shared, &other] {
                // Neither a recursive visit nor a different query on this
                // thread claims a slot or waits for another owner.
                let visited = std::cell::Cell::new(0);
                let nested = SharedReads::read(
                    Some(reads),
                    1,
                    || {
                        visited.set(visited.get() + 1);
                        None
                    },
                    || 2,
                );
                assert_eq!((nested, visited.get()), (2, 1));
            }
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let result = SharedReads::read_for(
                        Some(&shared),
                        1,
                        miss,
                        || 3,
                        std::time::Duration::ZERO,
                    );
                    assert_eq!(result, 3);
                });
            });
            4
        });
        assert_eq!(answer, 4);
        assert!(!OWNS_READ.get());
        let failed = std::panic::catch_unwind(|| {
            SharedReads::read(Some(&shared), 1, miss, || panic!("failed analysis"))
        });
        assert!(failed.is_err());
        assert!(!OWNS_READ.get());
        assert_eq!(
            SharedReads::read(Some(&shared), 1, miss, || {
                assert!(OWNS_READ.get());
                5
            }),
            5
        );
    }

    #[test]
    fn replacement_and_generation_eviction_drop_outside_the_lock() {
        use std::sync::Weak;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Probe(Weak<Recent<u32, Probe>>, Arc<AtomicUsize>);
        impl Drop for Probe {
            fn drop(&mut self) {
                if let Some(cache) = self.0.upgrade() {
                    assert!(cache.parts.try_lock().is_ok());
                    self.1.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let cache = Arc::new(Recent::new(100));
        let count = Arc::new(AtomicUsize::new(0));
        let add = |n| {
            cache.insert(
                n,
                Arc::new(Probe(Arc::downgrade(&cache), count.clone())),
                25,
            )
        };
        add(1);
        add(1);
        assert_eq!(count.load(Ordering::Relaxed), 1);
        add(2);
        add(3);
        add(4);
        // Promoting key 1 discards key 2 and retires the old generation.
        assert!(cache.get(&1).is_some());
        assert_eq!(count.load(Ordering::Relaxed), 2);
        add(5);
        add(6);
        assert_eq!(count.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn what_was_used_last_stays_within_the_bytes() {
        let recent = Recent::new(100);
        let has = |key: u32| recent.get(&key).is_some();
        for key in 0..5 {
            recent.insert(key, Arc::new(key), 10);
        }
        assert!((0..5).all(has));
        // The next one starts a new part, and what is asked for moves there.
        recent.insert(5, Arc::new(5), 10);
        assert!(has(0) && has(1));
        for key in 6..9 {
            recent.insert(key, Arc::new(key), 10);
        }
        let held: Vec<u32> = (0..9).filter(|&key| has(key)).collect();
        assert_eq!(held, [0, 1, 5, 6, 7, 8]);
        let parts = recent.parts();
        let bytes = |part: &HashMap<_, (Arc<u32>, usize)>| part.values().map(|row| row.1).sum();
        let (young, old): (usize, usize) = (bytes(&parts.young), bytes(&parts.old));
        assert_eq!(young, parts.held);
        assert!(young <= 50 && old <= 50, "{young} {old}");
    }

    #[test]
    fn one_value_counts_once_and_a_large_one_is_not_kept() {
        let recent = Recent::new(100);
        recent.insert('a', Arc::new(1), 30);
        recent.insert('a', Arc::new(1), 30);
        assert_eq!(recent.parts().held, 30);
        recent.insert('b', Arc::new(2), 51);
        assert!(recent.get(&'b').is_none());
        assert_eq!(recent.get(&'a').as_deref(), Some(&1));
    }
}

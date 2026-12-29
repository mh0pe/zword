//! Optional sweep priorities from a complete profile of the same entries.
//! Hints change only dispatch order. No analyzed data is loaded from a profile.
use std::io::{BufRead, BufReader, Read};

const HEADER: &str = "index,address,worker,start_ns,elapsed_ns,cpu_ns,user_cycles,allocation_requests,requested_bytes,analyze_entries,refine_entries,ssa_entries,simplify_entries,layout_entries";

fn costs(reader: impl BufRead, entries: &[u64]) -> Option<Vec<u64>> {
    let mut lines = reader.lines();
    if lines.next()?.ok()? != HEADER {
        return None;
    }
    let mut ns = vec![0; entries.len()];
    for _ in entries {
        let row = lines.next()?.ok()?;
        let mut fields = row.split(',');
        let index: usize = fields.next()?.parse().ok()?;
        let addr = u64::from_str_radix(fields.next()?.strip_prefix("0x")?, 16).ok()?;
        if *entries.get(index)? != addr || ns[index] != 0 {
            return None;
        }
        let elapsed = fields.nth(2)?;
        let cpu = fields.next()?;
        let raw = if cpu.is_empty() { elapsed } else { cpu };
        ns[index] = raw.parse::<u64>().ok()?.max(1);
    }
    (lines.next()?.ok()? == "# complete" && lines.next().is_none()).then_some(ns)
}

pub(super) fn apply(entries: &[u64], edges: &[(u32, u32)], ranks: &mut [u32]) {
    if std::env::var_os("ZWORD_FUNCTION_SPAN").as_deref() == Some(std::ffi::OsStr::new("1")) {
        prioritize(&estimates(entries), edges, ranks);
        return;
    }
    let Some(path) = std::env::var_os("ZWORD_FUNCTION_COSTS") else {
        return;
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let Ok(file) = options.open(path) else {
        return;
    };
    let limit = (entries.len() as u64)
        .saturating_mul(320)
        .saturating_add(512);
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() < limit)
    {
        return;
    }
    if let Some(ns) = costs(BufReader::new(file.take(limit)), entries) {
        prioritize(&ns, edges, ranks);
    }
}

// Approximate a function's size before analysis. Cap gaps between sections
// and charge fixed setup to limit the influence of alignment and tiny stubs.
fn estimates(entries: &[u64]) -> Vec<u64> {
    entries
        .iter()
        .enumerate()
        .map(|(i, &start)| {
            let distance = entries
                .get(i + 1)
                .and_then(|end| end.checked_sub(start))
                .unwrap_or(64);
            distance.min(16_384) + 64
        })
        .collect()
}

// Orient every edge according to the existing deterministic DFS order. This
// also retains the old ordering of back edges in recursive components. The
// remaining span of a prerequisite includes the longest chain it unlocks.
fn prioritize(ns: &[u64], edges: &[(u32, u32)], ranks: &mut [u32]) {
    let mut dependencies: Vec<(u32, u32)> = edges
        .iter()
        .map(|&(a, b)| {
            if ranks[a as usize] > ranks[b as usize] {
                (a, b)
            } else {
                (b, a)
            }
        })
        .collect();
    dependencies.sort_unstable_by_key(|&(later, _)| std::cmp::Reverse(ranks[later as usize]));
    let mut span = ns.to_vec();
    for (later, earlier) in dependencies {
        let i = earlier as usize;
        span[i] = span[i].max(span[later as usize].saturating_add(ns[i]));
    }
    let mut order: Vec<u32> = (0..ranks.len() as u32).collect();
    order.sort_unstable_by_key(|&i| (std::cmp::Reverse(span[i as usize]), ranks[i as usize]));
    for (pos, i) in order.into_iter().enumerate() {
        ranks[i as usize] = pos as u32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn estimates_bound_gaps_and_handle_last_entry() {
        assert!(estimates(&[]).is_empty());
        assert_eq!(estimates(&[0, 4, u64::MAX, 1]), [68, 16_448, 128, 128]);
    }
    #[test]
    fn longest_chain_moves_first_without_reversing_recursion() {
        let mut ranks = [0, 1, 2, 3, 4];
        let deps = [(4, 3), (3, 4), (3, 2), (1, 0)];
        prioritize(&[3, 2, 1, 1, 15], &deps, &mut ranks);
        assert_eq!(ranks, [3, 4, 0, 1, 2]);
        let mut ranks = [0, 1, 2, 3, 4];
        prioritize(&[1, 2, u64::MAX, 3, 1], &deps, &mut ranks);
        assert!(ranks[2] < ranks[3] && ranks[3] < ranks[4] && ranks[0] < ranks[1]);
    }
    #[test]
    fn reject_missing_duplicate_and_stale_indexes() {
        let row = "1,0x20,0,0,7,,0,0,0,0,0,0,0,0";
        let run = format!("{HEADER}\n{row}\n0,0x10,1,0,6,4,0,0,0,0,0,0,0,0\n# complete\n");
        assert_eq!(costs(run.as_bytes(), &[16, 32]), Some(vec![4, 7]));
        assert!(costs(run.as_bytes(), &[16, 33]).is_none());
        assert!(costs(run.replace("# complete", "").as_bytes(), &[16, 32]).is_none());
        assert!(costs(run.replace("0,0x10", "1,0x20").as_bytes(), &[16, 32]).is_none());
    }
}

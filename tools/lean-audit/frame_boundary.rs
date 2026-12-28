// Standalone microbenchmark of the two sorted-boundary queries in
// src/decompile/inferred_types/frame.rs. No knowledge of Zword traffic.
use std::hint::black_box;
use std::time::Instant;

fn scan(xs: &[i64], target: i64, strict: bool) -> Option<i64> {
    if strict {
        xs.iter().copied().find(|&x| x > target)
    } else {
        xs.iter().copied().find(|&x| x >= target)
    }
}

fn indexed(xs: &[i64], target: i64, strict: bool) -> Option<i64> {
    let pos = if strict {
        xs.partition_point(|&x| x <= target)
    } else {
        xs.partition_point(|&x| x < target)
    };
    xs.get(pos).copied()
}

fn trial(xs: &[i64], keys: &[(i64, bool)], f: impl Fn(&[i64], i64, bool) -> Option<i64>) -> u128 {
    let start = Instant::now();
    for &(target, strict) in keys {
        black_box(f(black_box(xs), target, strict));
    }
    start.elapsed().as_nanos()
}

fn main() {
    println!("n\tqueries\tlinear_ns\tpartition_ns");
    for n in [0, 1, 4, 8, 16, 32, 64, 128, 256, 512, 1024] {
        let xs: Vec<i64> = (-n..0).map(|i| i * 8).collect();
        let mut seed: u64 = 720938;
        let keys: Vec<_> = (0..65536)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let key = ((seed >> 24) % (n as u64 + 2)) as i64 - n - 1;
                (key * 8 + ((seed >> 57) & 1) as i64, seed & (1 << 59) != 0)
            })
            .collect();
        for &(key, strict) in &keys {
            assert_eq!(scan(&xs, key, strict), indexed(&xs, key, strict));
        }
        let mut a = [0; 9];
        let mut b = [0; 9];
        for i in 0..a.len() {
            if i % 2 == 0 {
                a[i] = trial(&xs, &keys, scan);
                b[i] = trial(&xs, &keys, indexed);
            } else {
                b[i] = trial(&xs, &keys, indexed);
                a[i] = trial(&xs, &keys, scan);
            }
        }
        a.sort_unstable();
        b.sort_unstable();
        println!("{n}\t{}\t{}\t{}", keys.len(), a[4], b[4]);
    }
}

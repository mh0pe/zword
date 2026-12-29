//! Experimental bounded console translator. No automatic execution of emitted C.
#[path = "../console/mod.rs"]
mod console;
use clap::Parser;
use console::*;
use std::path::PathBuf;
fn number(s: &str) -> Res<u32> {
    if let Some(h) = s.strip_prefix("0x") {
        u32::from_str_radix(h, 16)
    } else {
        s.parse()
    }
    .map_err(|_| format!("invalid address {s}"))
}
#[derive(Parser)]
#[command(about = "Lift a console routine to standalone CPU-state C, with JSON evidence on stderr")]
struct Args {
    /// gamecube, wii, ps2 or xbox
    platform: String,
    input: PathBuf,
    /// Address, symbol, or entry
    #[arg(default_value = "entry")]
    entry: String,
    /// Maximum number of instruction nodes
    #[arg(long, default_value_t = 4096)]
    limit: usize,
    /// Include observed guest targets from an image-specific JSON binding manifest.
    #[arg(long, conflicts_with = "rel_base")]
    bindings: Option<PathBuf>,
    /// Also lift disconnected trace sites without counting them as candidate entries.
    #[arg(long, requires_all = ["bindings", "entries"])]
    trace_sites: bool,
    /// Add a possible indirect target (repeatable)
    #[arg(long,value_parser=number)]
    target: Vec<u32>,
    /// Guest vtable address point, first virtual slot (repeatable)
    #[arg(long,value_parser=number)]
    vtable: Vec<u32>,
    /// Treat a PC as a successful block exit without executing it (repeatable)
    #[arg(long,value_parser=number)]
    stop_at: Vec<u32>,
    /// Generate an auxiliary physical MEM1 fetch module for a PowerPC DOL.
    #[arg(long, requires = "module_dir", conflicts_with_all = ["raw_base", "rel_base", "bindings"])]
    mem1_physical: bool,
    /// Use raw code, with this base address
    #[arg(long,value_parser=number)]
    raw_base: Option<u32>,
    /// Load a Nintendo REL at this base
    #[arg(long,value_parser=number,conflicts_with="raw_base")]
    rel_base: Option<u32>,
    /// File of guest entry PCs, one per line. Analyze the union and emit a JSON census.
    #[arg(long,conflicts_with_all=["stop_at","vtable","inspect"])]
    entries: Option<PathBuf>,
    /// Emit a shared, sharded C11 dispatcher to a new directory for --entries.
    #[arg(long, requires = "entries")]
    module_dir: Option<PathBuf>,
    /// Only emit a JSON report, to stdout
    #[arg(long)]
    inspect: bool,
    /// Require every static edge to resolve and reject dynamic control flow
    #[arg(long)]
    strict: bool,
}
fn run(args: Args) -> Res<()> {
    let arch = match args.platform.as_str() {
        "gamecube" | "wii" => Target::Power,
        "xbox" => Target::Xbox,
        "ps2" => Target::Ps2,
        _ => return Err("expected gamecube, wii, xbox or ps2".into()),
    };
    let length = std::fs::metadata(&args.input)
        .map_err(|e| e.to_string())?
        .len();
    if length == 0 || length > 256 * 1024 * 1024 {
        return Err("image size must be 1..256 MiB".into());
    }
    let bytes = std::fs::read(&args.input).map_err(|e| e.to_string())?;
    let tables = if arch == Target::Xbox && args.raw_base.is_none() {
        Some(xbox::data_sections(&bytes)?)
    } else {
        None
    };
    let img = if args.mem1_physical {
        if arch != Target::Power {
            return Err("physical MEM1 fetch requires a PowerPC DOL".into());
        }
        power::dol_mem1_text(&bytes)?
    } else if let Some(base) = args.raw_base {
        if (base as u64) + (bytes.len() as u64) > 1u64 << 32 {
            return Err("raw interval wraps".into());
        }
        Image {
            entry: base,
            symbols: Default::default(),
            sections: vec![(base, bytes.clone())],
        }
    } else if let Some(base) = args.rel_base {
        if arch != Target::Power {
            return Err("REL is only available on PowerPC".into());
        }
        console::power::rel(&bytes, base)?
    } else {
        arch.load(&bytes)?
    };
    let observations = if let Some(ref manifest) = args.bindings {
        if args.rel_base.is_some() {
            return Err("runtime bindings require a fixed image".into());
        }
        read_bindings(
            manifest,
            &args.platform,
            arch,
            &img,
            &bytes,
            args.raw_base.is_some(),
        )?
    } else {
        Bindings::new()
    };
    let entry = if args.entry == "entry" {
        img.entry
    } else if let Ok(n) = number(&args.entry) {
        n
    } else {
        let mut hits = img.symbols.iter().filter(|(_, name)| **name == args.entry);
        let a = *hits.next().ok_or("symbol not in image")?.0;
        if hits.next().is_some() {
            return Err("ambiguous symbol".into());
        }
        a
    };
    if args.target.len() + args.stop_at.len() + args.vtable.len() > 4096 {
        return Err("too many additional targets".into());
    }
    if let Some(path) = args.entries {
        let mut roots = std::fs::read_to_string(path)
            .map_err(|e| e.to_string())?
            .lines()
            .map(|s| number(s.trim()))
            .collect::<Res<Vec<_>>>()?;
        if roots.is_empty() || roots.len() > 65536 {
            return Err("require between 1 and 65536 entries".into());
        }
        roots.extend_from_slice(&args.target);
        let plan = |seeds: &[u32]| {
            analyze(
                arch,
                &img,
                tables.as_ref().unwrap_or(&img),
                seeds,
                2_000_000,
                &[],
                &observations,
            )
        };
        let mut graph = plan(&roots)?;
        let mut trace_roots = Vec::new();
        if args.trace_sites {
            // Adding every observed PC as an entry would break existing register
            // def-use chains. Only seed sites the original graph could not reach.
            for &pc in observations.keys() {
                if !graph.code.contains_key(&pc) {
                    trace_roots.push(pc);
                }
            }
            if !trace_roots.is_empty() {
                let mut seeds = roots.clone();
                seeds.extend_from_slice(&trace_roots);
                drop(graph);
                graph = plan(&seeds)?;
            }
            for (&site, targets) in &observations {
                if let Some(&fixed) = graph.fixed.get(&site) {
                    if targets.iter().any(|&pc| pc != fixed) {
                        return Err(format!("trace contradicts fixed target at {site:#x}"));
                    }
                } else if graph.observations.get(&site) != Some(targets) {
                    return Err(format!("unapplied trace at {site:#x}"));
                }
                if let Some(pc) = targets.iter().find(|pc| !graph.code.contains_key(*pc)) {
                    return Err(format!("missing trace destination {pc:#x} at {site:#x}"));
                }
            }
        }
        if graph.gaps.values().any(|s| s == "instruction limit") {
            return Err("shared image exceeds node limit".into());
        }
        let mut census = graph.census(&roots);
        if args.trace_sites {
            census["trace_roots"] = serde_json::json!(trace_roots);
        }
        println!("{census}");
        if args.strict
            && (!graph.gaps.is_empty() || !graph.indirect.is_empty() || !graph.services.is_empty())
        {
            return Err("incomplete graph".into());
        }
        if let Some(dir) = args.module_dir {
            // Late modules must agree on the guest image and load address.
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(format!(
                "zword-console:1:{}:{:?}:{:?}:",
                args.platform, args.raw_base, args.rel_base
            ));
            h.update(&bytes);
            module(
                &graph,
                &dir,
                &format!("{:x}", h.finalize()),
                args.mem1_physical,
            )?;
        }
        return Ok(());
    }
    if args.limit == 0 || args.limit > 65536 {
        return Err("limit must be 1..65536".into());
    }
    let plan = |targets: &[u32]| {
        let mut roots = vec![entry];
        roots.extend_from_slice(targets);
        analyze(
            arch,
            &img,
            tables.as_ref().unwrap_or(&img),
            &roots,
            args.limit,
            &args.stop_at,
            &observations,
        )
    };
    let mut layout = plan(&args.target)?;
    let mut bindings = serde_json::Value::Null;
    if !args.vtable.is_empty() {
        let (mut extra, resolved) =
            virtual_targets(&layout, &img, tables.as_ref().unwrap_or(&img), &args.vtable)?;
        bindings = resolved;
        extra.extend(&args.target);
        layout = plan(&extra)?;
    }
    let mut report = layout.report(&img);
    if !bindings.is_null() {
        report["object_evidence"]["vtable_targets"] = bindings;
    }
    if args.inspect {
        println!("{report}")
    } else {
        eprintln!("{report}")
    }
    if !layout.code.contains_key(&entry) {
        return Err("cannot lift entry".into());
    }
    if args.strict
        && (!layout.gaps.is_empty() || !layout.indirect.is_empty() || !layout.services.is_empty())
    {
        return Err("incomplete graph".into());
    }
    if !args.inspect {
        print!("{}", generate(&layout))
    }
    Ok(())
}
fn main() {
    if let Err(e) = run(Args::parse()) {
        eprintln!("zword-console: {e}");
        std::process::exit(1)
    }
}

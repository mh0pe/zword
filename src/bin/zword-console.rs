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
    /// Add a possible indirect target (repeatable)
    #[arg(long,value_parser=number)]
    target: Vec<u32>,
    /// Guest vtable address point, first virtual slot (repeatable)
    #[arg(long,value_parser=number)]
    vtable: Vec<u32>,
    /// Treat a PC as a successful block exit without executing it (repeatable)
    #[arg(long,value_parser=number)]
    stop_at: Vec<u32>,
    /// Use raw code, with this base address
    #[arg(long,value_parser=number)]
    raw_base: Option<u32>,
    /// Load a Nintendo REL at this base
    #[arg(long,value_parser=number,conflicts_with="raw_base")]
    rel_base: Option<u32>,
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
    let tables = if arch == Target::Xbox && args.raw_base.is_none() && !args.vtable.is_empty() {
        Some(xbox::data_sections(&bytes)?)
    } else {
        None
    };
    let img = if let Some(base) = args.raw_base {
        if (base as u64) + (bytes.len() as u64) > 1u64 << 32 {
            return Err("raw interval wraps".into());
        }
        Image {
            entry: base,
            symbols: Default::default(),
            sections: vec![(base, bytes)],
        }
    } else if let Some(base) = args.rel_base {
        if arch != Target::Power {
            return Err("REL is only available on PowerPC".into());
        }
        console::power::rel(&bytes, base)?
    } else {
        arch.load(&bytes)?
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
    let mut layout = analyze(arch, &img, entry, args.limit, &args.target, &args.stop_at)?;
    let mut bindings = serde_json::Value::Null;
    if !args.vtable.is_empty() {
        let (mut extra, resolved) =
            virtual_targets(&layout, &img, tables.as_ref().unwrap_or(&img), &args.vtable)?;
        bindings = resolved;
        extra.extend(&args.target);
        layout = analyze(arch, &img, entry, args.limit, &extra, &args.stop_at)?;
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
    if args.strict && (!layout.gaps.is_empty() || !layout.indirect.is_empty()) {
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

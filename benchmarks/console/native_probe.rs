//! Inspect the first instruction of each padded slot in a generated x86-64 ELF.
use std::path::Path;
use zword::{
    analysis::{Limits, analyze_function},
    image::Image,
    ir::lift_function,
};
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let image = Image::open(Path::new(&args[1])).unwrap();
    for i in 0..args[2].parse::<u64>().unwrap() {
        let pc = 0x400000 + i * 512;
        let graph = analyze_function(
            &image,
            pc,
            Limits {
                max_instructions: 4,
                max_blocks: 4,
            },
        )
        .unwrap();
        let ir = lift_function(&graph);
        if let Some(ins) = ir
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .find(|x| x.address == pc)
        {
            println!("{i} {} {:?}", ins.size, ins.status);
        } else {
            println!("{i} 0 Absent")
        }
    }
}

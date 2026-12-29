use super::*;
use std::fmt::Write;
pub fn generate(layout: &Layout) -> String {
    let arch = layout.arch;
    let mut c = format!(
        "#define Z_BIG {}\n{}\n{}\n",
        u8::from(arch == Target::Power),
        include_str!("cpu.h"),
        match arch {
            Target::Power => power::HELPERS,
            Target::Ps2 => ps2::HELPERS,
            Target::Xbox => xbox::HELPERS,
        }
    );
    // A top level return terminates. Guest calls use real link registers / stack
    // slots, so a corrupted return address cannot cause arbitrary host control flow.
    writeln!(c,"int zrun(CPU *s, u32 budget) {{\n unsigned nesting=0; s->pc={}u;\n while(!s->fault){{\n {exits}\n if (!budget) return s->fault=2; --budget;\n switch(s->pc){{",layout.entry,exits=layout.stops.iter().map(|x|format!("if(s->pc=={x}u) return 0;\n")).collect::<String>()).unwrap();
    for (pc, n) in &layout.code {
        let next = n.next;
        writeln!(c, "case {pc}u: {{ /* {pc:#010x} */").unwrap();
        if arch == Target::Ps2 {
            c.push_str("s->r[0]=s->hi[0]=0;\n");
        }
        let call = matches!(n.step.flow, Flow::Call(_) | Flow::IndirectCall(_));
        let ret = matches!(n.step.flow, Flow::Return | Flow::CondReturn(_));
        if ret {
            let source = match arch {
                Target::Ps2 => "(u32)s->r[31]",
                Target::Power => "s->lr",
                Target::Xbox => "rd32(s,(u32)s->r[4])",
            };
            writeln!(c, "u32 zret=nesting?{source}:0;").unwrap();
        }
        // Compute the destination before a link register or a delay slot can affect it.
        if let Flow::IndirectCall(expr) | Flow::Indirect(expr) = &n.step.flow {
            writeln!(c, "u32 zdst=(u32)({expr});").unwrap();
        }
        writeln!(c, "{{ {} }}\nif(s->fault) return s->fault;", n.step.c).unwrap();
        if let Flow::Branch(test, _) | Flow::Likely(test, _) = &n.step.flow {
            writeln!(c, "int ztake=!!({test});").unwrap();
        }
        if call {
            c.push_str("++nesting;\n");
            match arch {
                Target::Power => writeln!(c, "s->lr={next}u;"),
                Target::Ps2 => writeln!(c, "s->r[31]={next}u;"),
                Target::Xbox => writeln!(c, "s->r[4]=(u32)(s->r[4]-4);wr32(s,s->r[4],{next}u);"),
            }
            .unwrap();
        }
        if let Some(slot) = &n.slot {
            if matches!(n.step.flow, Flow::Likely(..)) {
                c.push_str("if(ztake)")
            }
            writeln!(c, "{{s->pc={}u; s->r[0]=s->hi[0]=0; {} }}", pc + 4, slot.c).unwrap();
        }
        if arch == Target::Ps2 {
            c.push_str("s->r[0]=s->hi[0]=0;\n");
        }
        c.push_str("if(s->fault) return s->fault;\n");
        match &n.step.flow {
            Flow::Next => writeln!(c, "s->pc={next}u;"),
            Flow::Jump(a) | Flow::Call(a) => writeln!(c, "s->pc={a}u;"),
            Flow::CondReturn(expr) => writeln!(
                c,
                "if({expr}){{if(!nesting) return 0; --nesting; s->pc=zret;}}else s->pc={next}u;"
            ),
            Flow::Return => writeln!(c, "if(!nesting) return 0; --nesting; s->pc=zret;"),
            Flow::Branch(_, a) | Flow::Likely(_, a) => writeln!(c, "s->pc=ztake?{a}u:{next}u;"),
            Flow::IndirectCall(_) | Flow::Indirect(_) => writeln!(c, "s->pc=zdst;"),
        }
        .unwrap();
        c.push_str("break;}\n");
    }
    c.push_str("default: return s->fault=3;\n}\n}\nreturn s->fault;\n}\n");
    c
}

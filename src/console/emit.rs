use super::*;
use std::fmt::Write;
fn header(arch: Target) -> String {
    format!(
        "#define Z_BIG {}\n{}\n{}\n#ifdef Z_CONSOLE_SERVICES\n{}\n#endif\n",
        u8::from(arch == Target::Power),
        include_str!("cpu.h"),
        match arch {
            Target::Power => power::HELPERS,
            Target::Ps2 => ps2::HELPERS,
            Target::Xbox => xbox::HELPERS,
        },
        match arch {
            Target::Power => include_str!("services/power.h"),
            Target::Ps2 => include_str!("services/ps2.h"),
            Target::Xbox => include_str!("services/xbox.h"),
        }
    )
}
fn step_code(s: &Step) -> String {
    if let Flow::Service(name) = &s.flow
        && s.c.is_empty()
    {
        let param = if name == "ee.syscall" {
            "(u32)s->r[3]"
        } else {
            "s->pc"
        };
        return format!(
            r#"if(!s->service||s->service(s,"{name}",{param})){{if(!s->fault)s->fault=10;}}"#
        );
    }
    s.c.clone()
}
pub fn generate(layout: &Layout) -> String {
    let mut c = header(layout.arch);
    // A top level return terminates. Guest calls use real link registers / stack
    // slots, so a corrupted return address cannot cause arbitrary host control flow.
    writeln!(c,"int zrun(CPU *s, u32 budget) {{\n unsigned nesting=0; s->pc={}u;\n while(!s->fault){{\n {exits}\n if (!budget) return s->fault=2; --budget;\n switch(s->pc){{",layout.entry,exits=layout.stops.iter().map(|x|format!("if(s->pc=={x}u) return 0;\n")).collect::<String>()).unwrap();
    for (pc, n) in &layout.code {
        emit_case(&mut c, layout, *pc, n)
    }
    c.push_str("default: return s->fault=3;\n}\n}\nreturn s->fault;\n}\n");
    c
}
fn emit_case(c: &mut String, layout: &Layout, pc: u32, n: &analysis::Node) {
    let arch = layout.arch;
    let next = n.next;
    writeln!(c, "case {pc}u: {{ /* {pc:#010x} */").unwrap();
    if arch == Target::Power {
        c.push_str("s->ppc_tb+=s->ppc_tb_step;\n");
    }
    if arch == Target::Ps2 {
        c.push_str("s->r[0]=s->hi[0]=0;\n");
    }
    let call = matches!(n.step.flow, Flow::Call(_) | Flow::IndirectCall(_));
    let ret = matches!(
        n.step.flow,
        Flow::TailService(_) | Flow::Return | Flow::CondReturn(_)
    );
    if ret {
        let source = match arch {
            Target::Ps2 => "(u32)s->r[31]",
            Target::Power => "(s->lr&~3u)",
            Target::Xbox => "rd32(s,(u32)s->r[4])",
        };
        writeln!(c, "u32 zret=nesting?{source}:0;").unwrap();
    }
    // Compute the destination before a link register or a delay slot can affect it.
    if let Flow::IndirectCall(expr) | Flow::Indirect(expr) = &n.step.flow {
        writeln!(c, "u32 zdst=(u32)({expr});").unwrap();
    }
    if let Some(addr) = layout.fixed.get(&pc) {
        writeln!(
            c,
            "if(s->fault)return s->fault; if(zdst!={addr}u)return s->fault=3;"
        )
        .unwrap();
    }
    writeln!(
        c,
        "if(s->fault)return s->fault; {{ {} }}\nif(s->fault) return s->fault;",
        step_code(&n.step)
    )
    .unwrap();
    if let Flow::Branch(test, _) | Flow::Likely(test, _) = &n.step.flow {
        writeln!(c, "int ztake=!!({test});").unwrap();
    }
    if let Some(taken) = n.taken {
        let expr = if let Flow::CondReturn(cond) = &n.step.flow {
            cond.as_str()
        } else {
            "ztake"
        };
        writeln!(c, "if(!!({expr})!={})return s->fault=3;", u8::from(taken)).unwrap();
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
        writeln!(
            c,
            "{{s->pc={}u; s->ee_bd=1; s->r[0]=s->hi[0]=0; {} if(!s->fault)s->ee_bd=0; }}",
            pc + 4,
            step_code(slot)
        )
        .unwrap();
    }
    if arch == Target::Ps2 {
        c.push_str("s->r[0]=s->hi[0]=0;\n");
    }
    c.push_str("if(s->fault) return s->fault;\n");
    match &n.step.flow {
            Flow::Trap=>writeln!(c,"return s->fault=9;"),
            Flow::Service(_) | Flow::Next => writeln!(c, "s->pc={next}u;"),
            Flow::Jump(a) | Flow::Call(a) => writeln!(c, "s->pc={a}u;"),
            Flow::CondReturn(expr) => writeln!(
                c,
                "if({expr}){{if(!nesting) return 0; --nesting; s->pc=zret;}}else s->pc={next}u;"
            ),
            Flow::TailService(_) | Flow::Return => writeln!(c, "if(!nesting) return 0; --nesting; s->pc=zret;"),
            Flow::Branch(_, a) | Flow::Likely(_, a) => writeln!(c, "s->pc=ztake?{a}u:{next}u;"),
            Flow::IndirectCall(_) | Flow::Indirect(_) => writeln!(c,
                "if(s->trace && s->trace->transfer)s->trace->transfer(s,{pc}u,zdst,{}u,nesting);s->pc=zdst;",u8::from(call)) ,
        }
        .unwrap();
    c.push_str("break;}\n");
}

// Dense text images can index directly into the first shard overlapping a
// 1 KiB PC bucket. The shard still checks every PC, including holes. Avoid
// expanding the table for sparse images or tiny modules.
fn part_index(ends: &[u32], start: u32) -> Option<String> {
    let first = start >> 10;
    let last = *ends.last()? >> 10;
    if ends.len() < 8 || last - first >= 16384 {
        return None;
    }
    let mut c = format!("#define Z_FIRST_BUCKET {first}u\nstatic const unsigned zfirst[]={{\n");
    let mut i = 0;
    for bucket in first..=last {
        while ends[i] >> 10 < bucket {
            i += 1;
        }
        write!(c, "{i},").unwrap();
        if (bucket - first) % 16 == 15 {
            c.push('\n');
        }
    }
    c.push_str("\n};\n");
    Some(c)
}

/// Each unit sees the same guest state. An indirect transfer selects a
/// compiled PC, never a host function supplied by the guest. Unmapped PCs
/// fault even if they fall between two cases in the same shard.
pub fn module(layout: &Layout, path: &std::path::Path, image: &str, physical: bool) -> Res<()> {
    use std::fs;
    let write =
        |file: &str, text: String| fs::write(path.join(file), text).map_err(|e| e.to_string());
    fs::create_dir(path).map_err(|e| format!("create new output directory: {e}"))?;
    write(
        "replay.h",
        header(layout.arch)
            + r#"
/* Hosts supply only generated modules they trust. A lookup receives a guest
 * PC, never a host code pointer derived from that PC. */
typedef struct ZModule {
    u32 abi, cpu_size;
    const char *image;
    int (*step)(CPU *,unsigned *,u32 *);
} ZModule;
typedef const ZModule *(*ZLookup)(void *,u32);
const ZModule *zmodule(void);
int zrun_linked(CPU *,u32 entry,u32 budget,ZLookup,void *);
int zrun_at(CPU *,u32 entry,u32 budget);
"#,
    )?;
    fs::write(
        path.join("nodes.bin"),
        layout
            .code
            .keys()
            .flat_map(|v| v.to_le_bytes())
            .collect::<Vec<_>>(),
    )
    .map_err(|e| e.to_string())?;
    let include = "#include \"replay.h\"\n";
    let mut driver = String::from(include);
    if physical {
        driver.push_str("#define Z_MEM1_PHYSICAL 1\n");
    }
    writeln!(driver, "#define Z_IMAGE \"{image}\"").unwrap();
    driver.push_str(
        "#ifdef __ELF__\n#define Z_LOCAL __attribute__((visibility(\"hidden\")))\n#else\n#define Z_LOCAL\n#endif\n",
    );
    let mut cases = String::new();
    let rows: Vec<_> = layout.code.iter().collect();
    for (id, chunk) in rows.chunks(768).enumerate() {
        let name = format!("zpart{id}");
        writeln!(driver, "Z_LOCAL int {name}(CPU *,unsigned *,u32 *);").unwrap();
        let mut body = format!(
            "{include}int {name}(CPU *s,unsigned *depth,u32 *remaining){{\nu32 budget=*remaining;unsigned nesting=*depth; switch(s->pc){{\n"
        );
        for &(pc, node) in chunk {
            emit_case(&mut body, layout, *pc, node)
        }
        body.push_str("default:return -1;\n}\n*remaining=budget;*depth=nesting;return 1;}\n");
        write(&format!("{name}.c"), body)?;
        writeln!(cases, "  {{{}u,{name}}},", chunk.last().unwrap().0).unwrap();
    }
    if rows.is_empty() {
        return Err("no executable nodes".into());
    }
    driver
        .push_str("static const struct {u32 end;int (*run)(CPU *,unsigned *,u32 *);} parts[]={\n");
    driver.push_str(&cases);
    driver.push_str("};\n");
    let ends: Vec<_> = rows.chunks(768).map(|c| *c.last().unwrap().0).collect();
    if let Some(index) = part_index(&ends, *rows[0].0) {
        driver.push_str(&index);
    }
    driver.push_str(
        r#"
/* -1 is reserved for a missing PC. A miss must have no side effects. */
static int zstep(CPU *s,unsigned *depth,u32 *remaining){
#ifdef Z_MEM1_PHYSICAL
    if (s->ppc_msr & 0x20u) return -1; /* IR enabled, do not alias fetches */
#endif
#ifdef Z_FIRST_BUCKET
    u32 bucket=(s->pc>>10)-Z_FIRST_BUCKET;
    if(bucket>=sizeof(zfirst)/sizeof(*zfirst))return -1;
    unsigned lo=zfirst[bucket];
    while(lo<sizeof(parts)/sizeof(*parts) && s->pc>parts[lo].end)++lo;
#else
    unsigned lo=0, hi=sizeof(parts)/sizeof(*parts);
    while(lo<hi){
        unsigned m=lo+(hi-lo)/2;
        if(s->pc>parts[m].end)lo=m+1;else hi=m;
    }
#endif
    if(lo==sizeof(parts)/sizeof(*parts))return -1;
    return parts[lo].run(s,depth,remaining);
}
static const ZModule local_module={1,sizeof(CPU),Z_IMAGE,zstep};
const ZModule *zmodule(void){return &local_module;}
static int zdrive(CPU *s,u32 entry,u32 budget,ZLookup lookup,void *ctx){
    unsigned depth=0;
    const ZModule *extra=NULL;
    s->pc=entry;
    while(!s->fault){
        if(!budget)return s->fault=2;
        --budget;
        int rc=zstep(s,&depth,&budget);
        if(rc<0 && extra)rc=extra->step(s,&depth,&budget);
        if(rc<0 && lookup){
            extra=lookup(ctx,s->pc);
            if(!extra || extra->abi!=local_module.abi || extra->cpu_size!=sizeof(CPU) ||
               !extra->image || strcmp(extra->image,Z_IMAGE) || !extra->step)
                return s->fault=3;
            rc=extra->step(s,&depth,&budget);
        }
        if(rc<0)return s->fault=3;
        if(!rc)break;
    }
    return s->fault;
}
int zrun_linked(CPU *s,u32 entry,u32 budget,ZLookup lookup,void *ctx){
    return zdrive(s,entry,budget,lookup,ctx);
}
int zrun_at(CPU *s,u32 entry,u32 budget){
    return zdrive(s,entry,budget,NULL,NULL);
}
"#,
    );
    write("dispatch.c", driver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_buckets() {
        let ends = [1023, 1024, 1033, 2051, 3055, 5119, 5120, 8192];
        let index = part_index(&ends, 100).unwrap();
        assert!(index.contains("0,1,3,5,5,6,7,7,7,"));
        assert!(part_index(&[], 0).is_none());
        assert!(part_index(&ends[..4], 0).is_none());
        assert!(part_index(&[u32::MAX; 8], 0).is_none());
        let top = part_index(&[u32::MAX; 8], u32::MAX - 1024).unwrap();
        assert!(top.contains("0,0,"));
    }
}

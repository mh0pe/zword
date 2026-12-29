//! Original Xbox. Lift code from verified executable XBE sections only.
//! Guest registers follow Intel encoding: eax ecx edx ebx esp ebp esi edi.
//! The stack is guest memory. RET n is callee cleanup, RET is caller cleanup.
//! The exporter does not guess a prototype for an indirect transfer.
use super::*;
use iced_x86::{ConditionCode, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::io::Cursor;
use zword::xbe;
#[path = "xbox/kernel.rs"]
mod kernel;

pub fn load(data: &[u8]) -> Res<Image> {
    let mut input = Cursor::new(data);
    let info = xbe::parse(&mut input, data.len() as u64).map_err(|e| e.to_string())?;
    let mut symbols = std::collections::BTreeMap::new();
    for item in xbe::parse_exports(&mut input, &info)
        .map_err(|e| e.to_string())?
        .entries
    {
        if let Some(name) = item.names.first() {
            symbols.insert(item.address as u32, name.name.clone());
        }
    }
    if info.kernel_thunks.status == xbe::KernelThunkStatus::Complete {
        for slot in info.kernel_thunks.entries {
            if let Some(sig) = kernel::signature(slot.ordinal) {
                symbols.insert(
                    slot.address as u32,
                    format!("xboxkrnl!{}:{sig}", slot.ordinal),
                );
            }
        }
    }
    let mut sections = Vec::new();
    for sec in info.sections {
        if !sec.executable || sec.file_size == 0 {
            continue;
        }
        let start = sec.file_offset as usize;
        let end = start + sec.file_size.min(sec.memory_size) as usize;
        sections.push((
            sec.address as u32,
            data.get(start..end).ok_or("XBE section range")?.to_vec(),
        ));
    }
    Ok(Image {
        entry: info.entry as u32,
        sections,
        symbols,
    })
}

pub fn annotate(image: &Image, bytes: &[u8], step: &mut Step) {
    if let [0xff, 0x15 | 0x25, a, b, c, d, ..] = bytes
        && let Some(symbol) = image.symbols.get(&u32::from_le_bytes([*a, *b, *c, *d]))
        && symbol.starts_with("xboxkrnl!")
        && symbol
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_!:-".contains(&b))
    {
        step.c.insert_str(0, &format!("/* {symbol} */ "));
    }
}

pub const HELPERS: &str = r#"
// x86 flags. Only architecturally defined flags are meaningful.
static inline u32 ix_szp(u32 v,u32 w){
  u32 x=v&255u; x^=x>>4;
  return (((0x9669u>>(x&15u))&1u)<<2) | ((!v)<<6) | (((v>>(w-1))&1u)<<7);
}
static inline u32 ix_alu(CPU*s,u32 a,u32 b,u32 w,u32 k){
  u32 m=0xffffffffu>>(32-w),sign=1u<<(w-1),v,f=0,carry=s->flags&1;
  a&=m; b&=m;
  if(k<=3){
    u32 c=k>=2?carry:0;
    unsigned long long t=(unsigned long long)b+c;
    v=(a+((k&1)?-(u32)t:(u32)t))&m;
    f=(k&1)?(a<t):((unsigned long long)a+t>m);
    f|=((a^b^v)&16u)|(((a^v)&((k&1)?(a^b):~(a^b))&sign)?2048u:0u);
  }else v=k==4?(a&b):k==5?(a|b):(a^b);
  s->flags=(s->flags&~0x8d5u)|f|ix_szp(v,w);
  return v;
}
static inline u32 ix_shift(CPU*s,u32 v,u32 n,u32 w,u32 k){
  u32 sign=1u<<(w-1),mask=0xffffffffu>>(32-w),carry=0,old=v;
  n&=31;
  if(!n)return v;
  for(u32 j=0;j<n;j++) {
    carry=k?(v&1):!!(v&sign);
    v=!k?(v<<1)&mask:(v>>1)|(k==2?(sign&v):0);
  }
  u32 ov=n==1?(!k?(!!(v&sign)^carry):k==1?!!(old&sign):0):0;
  s->flags=(s->flags&~0x8c5u)|ix_szp(v,w)|carry|(ov<<11);
  return v;
}
static inline u32 ix_imul(CPU*s,u32 a,u32 b) {
  long long p=(long long)(int32_t)a*(int32_t)b;
  s->flags=(s->flags&~0x801u)|((p>INT32_MAX||p<INT32_MIN)?0x801u:0);
  return (u32)p;
}
static inline u32 ix_bits(float x){u32 u; memcpy(&u,&x,4);return u;}
static inline float ix_f32(u32 u){float x;memcpy(&x,&u,4);return x;}
static inline uint64_t ix_bits64(double x){uint64_t u;memcpy(&u,&x,8);return u;}
static inline double ix_f64(uint64_t u){double x;memcpy(&x,&u,8);return x;}
static inline u32 ix_fcmp(long double a,long double b){
  return a<b?1u:a>b?0u:a==b?64u:69u;
}
// The arithmetic profile assumes masked exceptions, round-to-nearest,
// and host long double. The guest rounding mode also applies to FRNDINT
// and integer stores, including code that temporarily changes the mode.
static inline long double ix_round(long double x,u32 mode) {
  if (mode==3) return truncl(x);
  if (mode==2) return ceill(x);
  if (mode==1) return floorl(x);
  long double y=truncl(x), d=fabsl(x-y);
  return d>0.5L || (d==0.5L && fmodl(y,2.0L)!=0) ? y+copysignl(1.0L,x) : y;
}
static inline u32 ix_ftoi(long double x,u32 mode) {
  long double y=ix_round(x,mode);
  return (y>=-2147483648.0L&&y<2147483648.0L)?(u32)(int32_t)y:0x80000000u;
}
"#;

fn gpr(reg: Register) -> Option<(u32, u32, u32)> {
    use Register::*;
    let n = reg as u32;
    if (EAX as u32..=EDI as u32).contains(&n) {
        Some((n - EAX as u32, 32, 0))
    } else if (AX as u32..=DI as u32).contains(&n) {
        Some((n - AX as u32, 16, 0))
    } else if (AL as u32..=BL as u32).contains(&n) {
        Some((n - AL as u32, 8, 0))
    } else if (AH as u32..=BH as u32).contains(&n) {
        Some((n - AH as u32, 8, 8))
    } else {
        Option::None
    }
}

fn operand_address(i: &Instruction) -> Res<String> {
    let mut parts = vec![format!("0x{:x}u", i.memory_displacement32())];
    for (reg, scale) in [
        (i.memory_base(), 1),
        (i.memory_index(), i.memory_index_scale()),
    ] {
        if reg != Register::None {
            let Some((n, 32, _)) = gpr(reg) else {
                return Err("unsupported address register".into());
            };
            parts.push(format!("(u32)s->r[{n}]*{scale}u"));
        }
    }
    Ok(format!("({})", parts.join("+")))
}

fn bits(i: &Instruction, op: u32) -> Res<u32> {
    let w = match i.op_kind(op) {
        OpKind::Register => gpr(i.op_register(op)).ok_or("unsupported register")?.1,
        OpKind::Memory => i.memory_size().size() as u32 * 8,
        _ => return Err("unsupported operand width".into()),
    };
    if !matches!(w, 8 | 16 | 32) {
        return Err(format!("unsupported integer width {w}"));
    }
    Ok(w)
}
fn read(i: &Instruction, op: u32) -> Res<String> {
    use OpKind::*;
    match i.op_kind(op) {
        Register => {
            let (n, w, shift) = gpr(i.op_register(op)).ok_or("unsupported source")?;
            Ok(format!(
                "((u32)(s->r[{n}]>>{shift})&0x{:x}u)",
                u32::MAX >> (32 - w)
            ))
        }
        Memory => Ok(format!("rd{}(s,{})", bits(i, op)?, operand_address(i)?)),
        Immediate8 | Immediate16 | Immediate32 | Immediate8to16 | Immediate8to32 => {
            Ok(format!("0x{:x}u", i.immediate(op) as u32))
        }
        _ => Err("unrecognized operand".into()),
    }
}

fn write(i: &Instruction, op: u32, v: &str) -> Res<String> {
    let w = bits(i, op)?;
    if i.op_kind(op) == OpKind::Memory {
        return Ok(format!("wr{w}(s,{},{v});", operand_address(i)?));
    }
    let (n, _, shift) = gpr(i.op_register(op)).ok_or("unsupported destination")?;
    if w == 32 {
        return Ok(format!("s->r[{n}]=(u32)({v});"));
    }
    let keep = !((u32::MAX >> (32 - w)) << shift);
    Ok(format!(
        "s->r[{n}]=(s->r[{n}]&0x{keep:x}u)|(((u32)({v})<<{shift})&~0x{keep:x}u);"
    ))
}

fn condition(cc: ConditionCode) -> Res<String> {
    use ConditionCode::*;
    let x = match cc {
        o => "(s->flags&2048)",
        no => "!(s->flags&2048)",
        b => "(s->flags&1)",
        ae => "!(s->flags&1)",
        e => "(s->flags&64)",
        ne => "!(s->flags&64)",
        be => "(s->flags&65)",
        a => "!(s->flags&65)",
        s => "(s->flags&128)",
        ns => "!(s->flags&128)",
        p => "(s->flags&4)",
        np => "!(s->flags&4)",
        l => "((s->flags^(s->flags>>4))&128)",
        ge => "!((s->flags^(s->flags>>4))&128)",
        le => "((s->flags&64)|((s->flags^(s->flags>>4))&128))",
        g => "!((s->flags&64)|((s->flags^(s->flags>>4))&128))",
        _ => return Err("unexpected condition".into()),
    };
    Ok(x.to_string())
}

pub fn lift(bytes: &[u8], pc: u32) -> Res<Step> {
    use Mnemonic::*;
    let i = &Decoder::with_ip(32, bytes, pc as u64, DecoderOptions::NONE).decode();
    if i.is_invalid()
        || i.has_lock_prefix()
        || matches!(i.segment_prefix(), Register::GS | Register::FS)
    {
        return Err(format!("unsupported encoding at {pc:#x}"));
    }
    let mut reads = 0;
    let mut writes = 0;
    let mut factory = iced_x86::InstructionInfoFactory::new();
    for u in factory.info(i).used_registers() {
        use iced_x86::OpAccess::*;
        if let Some((n, w, _)) = gpr(u.register()) {
            if matches!(
                u.access(),
                Read | CondRead | ReadWrite | ReadCondWrite | CondWrite
            ) || w < 32
            {
                reads |= mask(n);
            }
            // The consumer intersects masks to infer *guaranteed*, full-register writes.
            // CMOV, CL-count shifts and byte/word outputs must not kill a live-in.
            if w == 32 && matches!(u.access(), Write | ReadWrite) {
                writes |= mask(n);
            }
        }
    }
    let mut flow = Flow::Next;
    let m = i.mnemonic();
    if matches!(m, Shl | Sal | Shr | Sar | Rol | Ror)
        && (i.op1_kind() == OpKind::Register || i.immediate8() & 31 == 0)
        && let Some((n, _, _)) = gpr(i.op0_register())
    {
        writes &= !mask(n);
    }
    let c = match m {
        Nop | Pause => String::new(),
        Mov => write(i, 0, &read(i, 1)?)?,
        Movzx | Movsx => {
            let v = read(i, 1)?;
            if m == Movzx {
                write(i, 0, &v)?
            } else {
                write(i, 0, &format!("(int{}_t)({v})", bits(i, 1)?))?
            }
        }
        Lea => write(i, 0, &operand_address(i)?)?,
        Cwde => "s->r[0]=(u32)(int16_t)s->r[0];".into(),
        Cdq => "s->r[2]=((u32)s->r[0]>>31)?0xffffffffu:0;".into(),
        Push if i.stack_pointer_increment() == -4 => format!(
            "{{ u32 a={}; s->r[4]=(u32)(s->r[4]-4); wr32(s,s->r[4],a); }}",
            read(i, 0)?
        ),
        Pop if i.stack_pointer_increment() == 4 => format!(
            "{{ u32 a=rd32(s,s->r[4]); s->r[4]=(u32)(s->r[4]+4); {} }}",
            write(i, 0, "a")?
        ),
        Leave if i.code() == iced_x86::Code::Leaved => {
            "s->r[4]=(u32)s->r[5]; s->r[5]=rd32(s,s->r[4]); s->r[4]=(u32)(s->r[4]+4);".into()
        }
        Ret if matches!(
            i.code(),
            iced_x86::Code::Retnd | iced_x86::Code::Retnd_imm16
        ) =>
        {
            flow = Flow::Return;
            format!("s->r[4]=(u32)(s->r[4]+{}u);", i.stack_pointer_increment())
        }
        Jmp | Call
            if matches!(
                i.code(),
                iced_x86::Code::Jmp_rel8_32
                    | iced_x86::Code::Jmp_rel32_32
                    | iced_x86::Code::Call_rel32_32
                    | iced_x86::Code::Jmp_rm32
                    | iced_x86::Code::Call_rm32
            ) =>
        {
            let direct = i.op0_kind() == OpKind::NearBranch32;
            flow = match (m == Call, direct) {
                (true, true) => Flow::Call(i.near_branch32()),
                (false, true) => Flow::Jump(i.near_branch32()),
                (true, false) => Flow::IndirectCall(read(i, 0)?),
                (false, false) => Flow::Indirect(read(i, 0)?),
            };
            String::new()
        }
        _ if i.is_jcc_short_or_near() && i.op0_kind() == OpKind::NearBranch32 => {
            flow = Flow::Branch(condition(i.condition_code())?, i.near_branch32());
            String::new()
        }
        Sete | Setne | Seta | Setae | Setb | Setbe | Setg | Setge | Setl | Setle | Sets | Setns
        | Setp | Setnp | Seto | Setno => {
            write(i, 0, &format!("!!({})", condition(i.condition_code())?))?
        }
        Cmove | Cmovne | Cmova | Cmovae | Cmovb | Cmovbe | Cmovg | Cmovge | Cmovl | Cmovle
        | Cmovs | Cmovns | Cmovp | Cmovnp | Cmovo | Cmovno => {
            format!(
                "{{ u32 a={}; if ({}) {{ {} }} }}",
                read(i, 1)?,
                condition(i.condition_code())?,
                write(i, 0, "a")?
            )
        }
        Add | Adc | Sub | Sbb | Cmp | Test | And | Or | Xor => {
            let k = match m {
                Add => 0,
                Sub | Cmp => 1,
                Adc => 2,
                Sbb => 3,
                And | Test => 4,
                Or => 5,
                _ => 6,
            };
            let v = format!(
                "ix_alu(s,{},{},{},{k})",
                read(i, 0)?,
                read(i, 1)?,
                bits(i, 0)?
            );
            if matches!(m, Cmp | Test) {
                format!("(void){v};")
            } else {
                write(i, 0, &v)?
            }
        }
        Not => write(i, 0, &format!("~({})", read(i, 0)?))?,
        Neg => write(
            i,
            0,
            &format!("ix_alu(s,0,{}, {},1)", read(i, 0)?, bits(i, 0)?),
        )?,
        Inc | Dec => {
            let expr = format!(
                "ix_alu(s,{},1,{}, {})",
                read(i, 0)?,
                bits(i, 0)?,
                u32::from(m == Dec)
            );
            format!(
                "{{ u32 cf=s->flags&1; {} s->flags=(s->flags&~1u)|cf; }}",
                write(i, 0, &expr)?
            )
        }
        Imul if i.op_count() > 1 && bits(i, 0)? == 32 => {
            let n = i.op_count() - 1;
            write(
                i,
                0,
                &format!("ix_imul(s,{},{})", read(i, n - 1)?, read(i, n)?),
            )?
        }
        Div | Idiv if bits(i, 0)? == 32 => {
            let a = read(i, 0)?;
            let qr = if m == Div {
                "uint64_t q=x/y; if(q>UINT32_MAX)return s->fault=8; s->r[0]=(u32)q; s->r[2]=(u32)(x%y);"
            } else {
                "int64_t t=(int64_t)x; int32_t d=(int32_t)y; if(t==INT64_MIN&&d==-1)return s->fault=8; int64_t q=t/d; if(q>INT32_MAX||q<INT32_MIN)return s->fault=8; s->r[0]=(u32)q; s->r[2]=(u32)(t%d);"
            };
            format!(
                "{{ uint64_t x=(s->r[2]<<32)|(u32)s->r[0]; u32 y={a}; if(!y)return s->fault=8; {qr} }}"
            )
        }
        Shl | Sal | Shr | Sar => {
            let k = match m {
                Shr => 1,
                Sar => 2,
                _ => 0,
            };
            write(
                i,
                0,
                &format!(
                    "ix_shift(s,{},{},{},{k})",
                    read(i, 0)?,
                    read(i, 1)?,
                    bits(i, 0)?
                ),
            )?
        }
        Rol | Ror if bits(i, 0)? == 32 => {
            let (v, cf, of) = if m == Rol {
                ("(x<<n)|(x>>(32-n))", "v&1", "(v>>31)^c")
            } else {
                ("(x>>n)|(x<<(32-n))", "v>>31", "(v>>31)^((v>>30)&1)")
            };
            format!(
                "{{u32 x={}, n=({})&31u; if(n){{u32 v={v},c={cf}; s->flags=(s->flags&~1u)|c; if(n==1)s->flags=(s->flags&~2048u)|(({of})<<11); {} }} }}",
                read(i, 0)?,
                read(i, 1)?,
                write(i, 0, "v")?
            )
        }
        _ => floating(i)?,
    };
    Ok(Step {
        len: i.len() as u32,
        c,
        flow,
        reads,
        writes,
    })
}

fn st(i: &Instruction, op: u32) -> Res<(String, u32)> {
    let reg = i.op_register(op);
    if !(Register::ST0..=Register::ST7).contains(&reg) {
        return Err("x87 register".into());
    }
    let k = reg as u32 - Register::ST0 as u32;
    Ok((format!("s->st[(s->top+{k})&7u]"), k + 1))
}
fn fp_value(i: &Instruction, op: u32) -> Res<(String, u32)> {
    if i.op_kind(op) == OpKind::Register {
        return st(i, op);
    }
    let a = operand_address(i)?;
    let v = match i.memory_size() {
        iced_x86::MemorySize::Float32 => format!("ix_f32(rd32(s,{a}))"),
        iced_x86::MemorySize::Float64 => format!("ix_f64(rd64(s,{a}))"),
        iced_x86::MemorySize::Int16 => format!("(int16_t)rd16(s,{a})"),
        iced_x86::MemorySize::Int32 => format!("(int32_t)rd32(s,{a})"),
        iced_x86::MemorySize::Int64 => format!("(int64_t)rd64(s,{a})"),
        _ => return Err("x87 memory format".into()),
    };
    Ok((v, 0))
}
fn floating(i: &Instruction) -> Res<String> {
    use Mnemonic::*;
    let m = i.mnemonic();
    let pop = "if(s->fault)return s->fault; s->top=(s->top+1)&7; s->depth--;";
    let top = "s->st[s->top]";
    let check = |n| format!("if (s->depth<{n}u || s->depth>8 || s->top>7) return s->fault=9; ");
    Ok(match m {
        Fld | Fild | Fldz | Fld1 | Fldpi | Fldln2 | Fldl2e | Fldl2t | Fldlg2 => {
            let (v, n) = match m {
                Fld | Fild => fp_value(i, 0)?,
                Fldz => ("0.0L".into(), 0),
                Fld1 => ("1.0L".into(), 0),
                Fldpi => ("3.14159265358979323846L".into(), 0),
                Fldln2 => ("0.6931471805599453094L".into(), 0),
                Fldl2e => ("1.44269504088896340736L".into(), 0),
                Fldl2t => ("3.32192809488736234787L".into(), 0),
                _ => ("0.30102999566398119521L".into(), 0),
            };
            let guard = if n != 0 {
                check(n)
            } else {
                "if(s->top>7)return s->fault=9; ".into()
            };
            format!(
                "{guard}{{ if(s->depth>=8)return s->fault=9; long double v={v}; if(s->fault)return s->fault; s->top=(s->top-1)&7; {top}=v; s->depth++; }}"
            )
        }
        Fstp | Fst | Fist | Fistp | Fisttp => {
            let (store, n) = if i.op0_kind() == OpKind::Register {
                let (x, n) = st(i, 0)?;
                (format!("{x}={top};"), n)
            } else {
                let a = operand_address(i)?;
                let rounding = if m == Fisttp {
                    "3"
                } else {
                    "(s->x87_control>>10)&3"
                };
                (
                    match i.memory_size() {
                        iced_x86::MemorySize::Float32 => {
                            format!("wr32(s,{a},ix_bits((float){top}));")
                        }
                        iced_x86::MemorySize::Float64 => {
                            format!("wr64(s,{a},ix_bits64((double){top}));")
                        }
                        iced_x86::MemorySize::Int32 => {
                            format!("wr32(s,{a},ix_ftoi({top},{rounding}));")
                        }
                        _ => return Err("x87 store format".into()),
                    },
                    1,
                )
            };
            format!(
                "{}{store}{}",
                check(n),
                if matches!(m, Fstp | Fistp | Fisttp) {
                    pop
                } else {
                    ""
                }
            )
        }
        Fadd | Faddp | Fsub | Fsubp | Fsubr | Fsubrp | Fmul | Fmulp | Fdiv | Fdivp | Fdivr
        | Fdivrp | Fiadd | Fisub | Fisubr | Fimul | Fidiv | Fidivr => {
            let (dest, dn) = if i.op_count() == 1 {
                (top.into(), 1)
            } else {
                st(i, 0)?
            };
            let (src, sn) = fp_value(i, i.op_count().checked_sub(1).ok_or("x87 operand missing")?)?;
            let op = match m {
                Fadd | Faddp | Fiadd => "+",
                Fmul | Fmulp | Fimul => "*",
                Fdiv | Fdivp | Fdivr | Fdivrp | Fidiv | Fidivr => "/",
                _ => "-",
            };
            let reverse = matches!(m, Fsubr | Fsubrp | Fdivr | Fdivrp | Fisubr | Fidivr);
            let (x, y) = if reverse {
                (&src, &dest)
            } else {
                (&dest, &src)
            };
            let tail = if matches!(m, Faddp | Fsubp | Fsubrp | Fmulp | Fdivp | Fdivrp) {
                pop
            } else {
                ""
            };
            format!(
                "{}{{if(s->x87_control&0xc00u)return s->fault=9; long double a={x},b={y}; if(s->fault)return s->fault; {dest}=a{op}b;}} {tail}",
                check(dn.max(sn))
            )
        }
        Fxch => {
            let (x, n) = st(i, i.op_count().checked_sub(1).ok_or("x87 operand missing")?)?;
            format!("{}{{ long double t={top}; {top}={x}; {x}=t; }}", check(n))
        }
        Frndint => format!("{}{top}=ix_round({top},(s->x87_control>>10)&3);", check(1)),
        Fchs | Fabs | Fsqrt | Fsin | Fcos => {
            let f = match m {
                Fchs => "-",
                Fabs => "fabsl",
                Fsqrt => "sqrtl",
                Fsin => "sinl",
                _ => "cosl",
            };
            let guard = if matches!(m, Fsqrt | Fsin | Fcos) {
                "if(s->x87_control&0xc00u)return s->fault=9; "
            } else {
                ""
            };
            format!("{}{guard}{top}={f}({top});", check(1))
        }
        Fcom | Fcomp | Fucom | Fucomp | Fcomi | Fcomip | Fucomi | Fucomip | Ftst | Fcompp
        | Fucompp => {
            let (x, n) = match m {
                Ftst => ("0.0L".into(), 1),
                Fcompp | Fucompp => ("s->st[(s->top+1)&7]".into(), 2),
                _ => fp_value(i, i.op_count().checked_sub(1).ok_or("x87 operand missing")?)?,
            };
            let assign = if matches!(m, Fcomi | Fucomi | Fcomip | Fucomip) {
                "s->flags=(s->flags&~0x8d5u)|v;"
            } else {
                "s->x87_status=(s->x87_status&~0x4500u)|(v<<8);"
            };
            let pops = match m {
                Fcompp | Fucompp => 2,
                Fcomp | Fucomp | Fcomip | Fucomip => 1,
                _ => 0,
            };
            format!(
                "{}{{ u32 v=ix_fcmp({top},{x}); if(s->fault)return s->fault; {assign} }} {}",
                check(n.max(1)),
                pop.repeat(pops)
            )
        }
        Fnstsw => write(i, 0, "(s->x87_status&~0x3800u)|((s->top&7)<<11)")?,
        Fnstcw => write(i, 0, "s->x87_control?s->x87_control:0x37fu")?,
        Fldcw => format!(
            "{{u32 cw={}; if(s->fault)return s->fault; if((cw&0x3fu)!=0x3fu)return s->fault=9; s->x87_control=cw;}}",
            read(i, 0)?
        ),
        Fninit => "s->top=s->depth=s->x87_status=0;s->x87_control=0x37f;".into(),
        Wait | Fnop => String::new(),
        _ => sse(i)?,
    })
}

fn xmm(r: Register) -> Res<u32> {
    if !(Register::XMM0..=Register::XMM7).contains(&r) {
        return Err("expected XMM".into());
    }
    Ok(r as u32 - Register::XMM0 as u32)
}
fn sse(i: &Instruction) -> Res<String> {
    use Mnemonic::*;
    let m = i.mnemonic();
    let packed = matches!(
        m,
        Movaps
            | Movups
            | Addps
            | Subps
            | Mulps
            | Divps
            | Sqrtps
            | Maxps
            | Minps
            | Andps
            | Andnps
            | Orps
            | Xorps
            | Shufps
            | Unpcklps
            | Unpckhps
    );
    let count = if packed { 4 } else { 1 };
    if i.op0_kind() == OpKind::Memory && matches!(m, Movss | Movaps | Movups) {
        let a = operand_address(i)?;
        let src = xmm(i.op1_register())?;
        let guard = if m == Movaps {
            format!("if({a}&15u)return s->fault=10;")
        } else {
            String::new()
        };
        return Ok(format!(
            "{guard}if(!z_in(s,{a},{count}*4))return s->fault; for(u32 j=0;j<{count};j++){{wr32(s,{a}+j*4,ix_bits(s->v[{src}][j]));}}"
        ));
    }
    if m == Cvtsi2ss && bits(i, 1)? == 32 {
        return Ok(format!(
            "s->v[{}][0]=(float)(int32_t)({});",
            xmm(i.op0_register())?,
            read(i, 1)?
        ));
    }
    let src = match i.op1_kind() {
        OpKind::Memory => {
            let a = operand_address(i)?;
            let guard = if packed && m != Movups {
                format!("if({a}&15u)return s->fault=10;")
            } else {
                String::new()
            };
            format!(
                "{guard}if(!z_in(s,{a},{count}*4))return s->fault; for(u32 j=0;j<{count};j++)b[j]=ix_f32(rd32(s,{a}+4*j));"
            )
        }
        OpKind::Register => format!("memcpy(b,s->v[{}],16);", xmm(i.op1_register())?),
        _ => return Err(format!("unsupported Xbox {m:?}")),
    };
    if matches!(m, Cvttss2si | Cvtss2si) && bits(i, 0)? == 32 {
        let result = write(
            i,
            0,
            if m == Cvttss2si {
                "ix_ftoi(b[0],3)"
            } else {
                "ix_ftoi(b[0],0)"
            },
        )?;
        return Ok(format!("{{float b[4];{src}{result}}}"));
    }
    let n = xmm(i.op0_register())?;
    let op = match m {
        Addps | Addss => "a[j]+b[j]",
        Subps | Subss => "a[j]-b[j]",
        Divps | Divss => "a[j]/b[j]",
        Mulps | Mulss => "a[j]*b[j]",
        Sqrtps | Sqrtss => "sqrtf(b[j])",
        Minss | Minps => "(a[j]<b[j]?a[j]:b[j])",
        Maxss | Maxps => "(a[j]>b[j]?a[j]:b[j])",
        Andps => "ix_f32(ix_bits(a[j])&ix_bits(b[j]))",
        Andnps => "ix_f32(~ix_bits(a[j])&ix_bits(b[j]))",
        Orps => "ix_f32(ix_bits(a[j])|ix_bits(b[j]))",
        Xorps => "ix_f32(ix_bits(a[j])^ix_bits(b[j]))",
        Movaps | Movups | Movss => "b[j]",
        Unpcklps => "(j&1?b[j>>1]:a[j>>1])",
        Unpckhps => "(j&1?b[2+(j>>1)]:a[2+(j>>1)])",
        Shufps => "(j<2?a:b)[(imm>>(2*j))&3]",
        Comiss | Ucomiss => {
            return Ok(format!(
                "{{float b[4];{src}s->flags=(s->flags&~0x8d5u)|ix_fcmp(s->v[{n}][0],b[0]);}}"
            ));
        }
        _ => return Err(format!("unsupported Xbox {m:?}")),
    };
    let decl = if m == Shufps {
        format!("u32 imm={};", i.immediate8())
    } else {
        String::new()
    };
    let lanes = if m == Movss && i.op1_kind() == OpKind::Memory {
        4
    } else {
        count
    };
    let lhs = if op.contains('a') {
        format!("float a[4];memcpy(a,s->v[{n}],16);")
    } else {
        String::new()
    };
    Ok(format!(
        "{{float b[4]={{0}};{lhs}{decl}{src}for(u32 j=0;j<{lanes};j++)s->v[{n}][j]={op};}}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guest_abi() {
        assert!(lift(&[0xc2, 0x08, 0], 0).unwrap().c.contains("+12u"));
        let mut step = lift(&[0xff, 0x15, 0, 0, 2, 0], 0).unwrap();
        let mut image = Image {
            entry: 0,
            sections: vec![],
            symbols: Default::default(),
        };
        image.symbols.insert(
            0x20000,
            format!("xboxkrnl!24:{}", kernel::signature(24).unwrap()),
        );
        annotate(&image, &[0xff, 0x15, 0, 0, 2, 0], &mut step);
        assert!(step.c.contains("ExQueryNonVolatileSetting:stdcall:20"));
        assert!(matches!(step.flow, Flow::IndirectCall(_)));
    }
    #[test]
    fn writes_are_unconditional_and_full_width() {
        let conditional = lift(&[0x0f, 0x44, 0xc1], 0).unwrap(); // cmove eax,ecx
        assert_eq!(conditional.writes & mask(0), 0);
        assert_eq!(lift(&[0x0f, 0x94, 0xc0], 0).unwrap().writes & mask(0), 0); // sete al
        assert_eq!(lift(&[0xd3, 0xe0], 0).unwrap().writes & mask(0), 0); // shl eax,cl
        assert_eq!(lift(&[0x89, 0xc8], 0).unwrap().writes & mask(0), mask(0));
    }
    #[test]
    fn floating_paths() {
        for code in [
            &[0xd9, 0x00][..],
            &[0xd8, 0x08],
            &[0xd9, 0x18],
            &[0x0f, 0x57, 0xc0],
            &[0xf3, 0x0f, 0x11, 0x00],
        ] {
            assert!(!lift(code, 0).unwrap().c.is_empty());
        }
        assert!(lift(&[0x64, 0x8b, 0x00], 0).is_err());
    }
}

// Read initialized table bytes separately to keep the set of dispatchable
// addresses limited to executable sections of the XBE.
pub fn data_sections(data: &[u8]) -> Res<Image> {
    let info = xbe::parse(&mut Cursor::new(data), data.len() as u64).map_err(|e| e.to_string())?;
    let mut sections = Vec::new();
    let mut total = 0usize;
    for sec in info.sections {
        let n = sec.file_size.min(sec.memory_size) as usize;
        let start = sec.file_offset as usize;
        if n == 0 {
            continue;
        }
        total = total.checked_add(n).ok_or("XBE size overflow")?;
        if total > 256 << 20 {
            return Err("excessive initialized XBE data".into());
        }
        let end = start.checked_add(n).ok_or("XBE offset overflow")?;
        sections.push((
            sec.address as u32,
            data.get(start..end).ok_or("XBE data range")?.to_vec(),
        ));
    }
    Ok(Image {
        entry: info.entry as u32,
        sections,
        symbols: BTreeMap::new(),
    })
}

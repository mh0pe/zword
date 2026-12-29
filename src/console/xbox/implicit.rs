//! Integer/string operations that have implicit operands. All addresses are
//! guest addresses. REP is interruptible at iteration boundaries by the same
//! instruction budget as straight-line replay.
use super::*;

pub(super) fn string(i: &Instruction) -> Res<String> {
    use Mnemonic::*;
    use OpKind::{MemoryESEDI, MemorySegESI};
    let (kind, unit) = match i.mnemonic() {
        Movsb => (0, 1),
        Movsw => (0, 2),
        Movsd => (0, 4),
        Stosb => (1, 1),
        Stosw => (1, 2),
        Stosd => (1, 4),
        Lodsb => (2, 1),
        Lodsw => (2, 2),
        Lodsd => (2, 4),
        Cmpsb => (3, 1),
        Cmpsw => (3, 2),
        Cmpsd => (3, 4),
        Scasb => (4, 1),
        Scasw => (4, 2),
        Scasd => (4, 4),
        _ => return Err("unsupported string operation".into()),
    };
    // Distinguishes implicit ESI/EDI addressing from 16-bit strings and
    // from the unrelated SSE2 MOVSD and CMPSD instructions.
    if ![i.op0_kind(), i.op1_kind()]
        .iter()
        .any(|&k| matches!(k, MemorySegESI | MemoryESEDI))
    {
        return Err("expected 32-bit implicit string operands".into());
    }
    let repeat = if i.has_repne_prefix() {
        2
    } else {
        u32::from(i.has_rep_prefix())
    };
    Ok(format!(
        "if(ix_string(s,&budget,{kind},{unit},{repeat}))return s->fault;"
    ))
}

pub(super) fn product(i: &Instruction) -> Res<String> {
    let w = bits(i, 0)?;
    let signed = i.mnemonic() == Mnemonic::Imul;
    Ok(format!(
        "{{ u32 src={}; if(s->fault)return s->fault; ix_mul(s,src,{w},{}); }}",
        read(i, 0)?,
        u32::from(signed)
    ))
}

// Narrow DIV/IDIV consume AX or DX:AX. Test the divisor and signed range
// before committing either output, even when the divisor aliases AX or DX.
pub(super) fn divide(i: &Instruction) -> Res<String> {
    let w = bits(i, 0)?;
    let divisor = read(i, 0)?;
    if !matches!(w, 8 | 16) {
        return Err("unexpected divide width".into());
    }
    let input = if w == 8 {
        "(u16)s->r[0]"
    } else {
        "((u32)s->r[2]<<16)|(u16)s->r[0]"
    };
    let signed = i.mnemonic() == Mnemonic::Idiv;
    let t = if signed { "i" } else { "u" };
    let n = w * 2;
    let limits = if signed {
        format!("q<INT{w}_MIN||q>INT{w}_MAX")
    } else {
        format!("q>UINT{w}_MAX")
    };
    let store = if w == 8 {
        "s->r[0]=((u32)s->r[0]&0xffff0000u)|(u8)q|((u32)(u8)r<<8);"
    } else {
        "s->r[0]=((u32)s->r[0]&0xffff0000u)|(u16)q; s->r[2]=((u32)s->r[2]&0xffff0000u)|(u16)r;"
    };
    Ok(format!(
        "{{i64 a=({t}{n})({input}),b=({t}{w})({divisor}); if(s->fault)return s->fault; if(!b)return s->fault=8; i64 q=a/b,r=a%b; if({limits})return s->fault=8; {store}}}"
    ))
}

pub(super) fn rotate(i: &Instruction) -> Res<String> {
    use Mnemonic::*;
    let w = bits(i, 0)?;
    let left = matches!(i.mnemonic(), Rol | Rcl);
    let through = matches!(i.mnemonic(), Rcl | Rcr);
    let x = read(i, 0)?;
    let n = read(i, 1)?;
    let shift = if left {
        "u32 out=!!(v&top);v=((v<<1)&mask)|in;"
    } else {
        "u32 out=v&1u;v=(v>>1)|(in?top:0u);"
    };
    let carry = if through {
        "cf"
    } else if left {
        "!!(v&top)"
    } else {
        "v&1u"
    };
    let ofs = if left {
        "!!(v&top)^cf"
    } else {
        "!!(v&top)^!!(v&(top>>1))"
    };
    let put = write(i, 0, "v")?;
    // Keeping all masked iterations (rather than reducing modulo width)
    // preserves the final carry for e.g. ROL AX,16.
    Ok(format!(
        "{{u32 v={x},n=({n})&31u,cf=s->flags&1u,top=1u<<({w}-1),mask=UINT32_MAX>>(32-{w}); (void)mask; if(s->fault)return s->fault; if(n){{for(u32 j=0;j<n;++j){{u32 in={carry}; {shift} cf=out;}} s->flags=(s->flags&~1u)|cf; if(n==1)s->flags=(s->flags&~2048u)|(({ofs})<<11); {put}}}}}"
    ))
}
pub(super) fn double_shift(i: &Instruction) -> Res<String> {
    let w = bits(i, 0)?;
    let a = read(i, 0)?;
    let b = read(i, 1)?;
    let count = read(i, 2)?;
    let put = write(i, 0, "v")?;
    let pair = if i.mnemonic() == Mnemonic::Shld {
        format!(
            "u64 pair=((u64)a<<{w})|b; u32 v=(u32)((pair<<n)>>{w})&mask; u32 cf=(u32)(pair>>(2*{w}-n))&1;"
        )
    } else {
        format!("u64 pair=((u64)b<<{w})|a; u32 v=(u32)(pair>>n)&mask; u32 cf=(u32)(pair>>(n-1))&1;")
    };
    Ok(format!(
        "{{u32 a={a},b={b},n=({count})&31,mask=UINT32_MAX>>(32-{w}); if(s->fault)return s->fault; if(n>{w})return s->fault=11; if(n){{{pair} s->flags=(s->flags&~0xc5u)|ix_szp(v,{w})|cf; if(n==1)s->flags=(s->flags&~2048u)|(((a^v)>>({w}-1))<<11);{put}}}}}"
    ))
}

pub(super) fn scan(i: &Instruction) -> Res<String> {
    let x = read(i, 1)?;
    let w = bits(i, 0)?;
    let first = if i.mnemonic() == Mnemonic::Bsf {
        0
    } else {
        w - 1
    };
    let step = if first == 0 { "++j" } else { "--j" };
    let put = write(i, 0, "j")?;
    // On zero, BSF and BSR set ZF and the destination is undefined.
    // Preserve the previous value, as on the reference hardware.
    Ok(format!(
        "{{u32 x={x};if(s->fault)return s->fault; if(!x)s->flags|=64u;else{{s->flags&=~64u;u32 j={first};while(!(x&(1u<<j))){step};{put}}}}}"
    ))
}

pub(super) fn bit(i: &Instruction) -> Res<String> {
    use Mnemonic::*;
    let w = bits(i, 0)?;
    let bit = read(i, 1)?;
    let change = match i.mnemonic() {
        Bts => "v|=flag;",
        Btr => "v&=~flag;",
        Btc => "v^=flag;",
        _ => "",
    };
    let (get, store) = if i.op0_kind() == OpKind::Memory {
        let a = operand_address(i)?;
        // The register form addresses a signed bit index into an array
        // of words. In the immediate form only the low index bits count.
        let offset = if i.op1_kind() == OpKind::Register {
            format!("+(u32)((i64)(i{w})(index&~({w}-1u))/8)")
        } else {
            String::new()
        };
        (
            format!("u32 addr={a}{offset},v=rd{w}(s,addr);"),
            format!("wr{w}(s,addr,v);"),
        )
    } else {
        (format!("u32 v={};", read(i, 0)?), write(i, 0, "v")?)
    };
    let put = if change.is_empty() {
        String::new()
    } else {
        store
    };
    Ok(format!(
        "{{u32 index={bit},flag=1u<<(index&({w}-1u));{get} if(s->fault)return s->fault; s->flags=(s->flags&~1u)|!!(v&flag); {change}{put}}}"
    ))
}

pub(super) fn exchange(i: &Instruction) -> Res<String> {
    use Mnemonic::*;
    let w = bits(i, 0)?;
    let b = read(i, 1)?;
    if i.op1_kind() != OpKind::Register {
        return Err("exchange source".into());
    }
    let second = write(i, 1, "v")?;
    let (get, put) = if i.op0_kind() == OpKind::Memory {
        (
            format!("u32 addr={},v=rd{w}(s,addr);", operand_address(i)?),
            format!("wr{w}(s,addr,x);"),
        )
    } else {
        (format!("u32 v={};", read(i, 0)?), write(i, 0, "x")?)
    };
    let effect = match i.mnemonic() {
        Xchg => format!("{put}{second}"),
        Xadd => format!("x=ix_alu(s,v,x,{w},0);{second}{put}"),
        Cmpxchg => format!(
            "if(!ix_alu(s,(u32)s->r[0],v,{w},1)){{{put}}}else{{s->r[0]=((u32)s->r[0]&~(UINT32_MAX>>(32-{w})))|v;}}"
        ),
        _ => return Err("exchange operation".into()),
    };
    Ok(format!(
        "{{u32 x={b};{get} if(s->fault)return s->fault;{effect}}}"
    ))
}

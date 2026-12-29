//! VU0 synchronous macro mode and selected packed EE operations.
//! The EE and VU share raw values only through explicit transfer operations.
//! No microprograms, asynchronous stepping or MAC/status flag timing.
//! Reference semantics: Emotion Engine instruction manual, VU0 macro
//! encodings in src/r5900/vector.rs and independent interpreter checks:
//! https://github.com/PCSX2/pcsx2/blob/master/pcsx2/MMI.cpp
//! https://github.com/PCSX2/pcsx2/blob/master/pcsx2/VUops.cpp
//! https://emuforge.org/emulators/ps2emu/docs/hw/vu/
use super::*;

pub(super) fn mmi(w: u32) -> Res<Step> {
    let (x, y, d, h, f) = (
        (w >> 21) & 31,
        (w >> 16) & 31,
        (w >> 11) & 31,
        (w >> 6) & 31,
        w & 63,
    );
    let (a, b, c) = (bits(x), bits(y), bits(d));
    let k = w & 2047;
    let bad = || format!("unsupported MMI {w:#x}");
    let pair = |lo: String, hi: String| Ok(emit(format!("ee_pair(s,{d},{lo},{hi});"), a | b, c));
    match k {
        0 | 1 | 0x20 | 0x21 => return product(w, k >= 0x20, true),
        0x18..=0x1b => return product(w, true, false),
        0x10 | 0x12 if x == 0 && y == 0 => {
            return Ok(write(
                d,
                if k == 0x10 { "s->hi1" } else { "s->lo1" }.into(),
                0,
            ));
        }
        0x11 | 0x13 if d == 0 && y == 0 => {
            return Ok(emit(
                format!("s->{}1={};", if k == 0x11 { "hi" } else { "lo" }, reg(x)),
                a,
                0,
            ));
        }
        0x004 if y == 0 => {
            return Ok(write(
                d,
                format!(
                    "ee_signbits((u32){}) | ((u64)ee_signbits({}>>32)<<32)",
                    reg(x),
                    reg(x)
                ),
                a,
            ));
        }
        0x089 | 0x0c9 | 0x0e9 => {
            let op = if k == 0x089 { "<<" } else { ">>" };
            let ty = if k == 0x0e9 { "i32" } else { "u32" };
            let shifted =
                |name: &str| format!("ee_sx(({ty})ee_{name}(s,{y}){op}(ee_{name}(s,{x})&31u))");
            return pair(shifted("lo"), shifted("hi"));
        }
        0x349 | 0x369 if d == 0 => {
            let unsigned = u32::from(k == 0x369);
            return Ok(emit(
                format!(
                    "ee_div(&s->lo0,&s->hi0,ee_lo(s,{x}),ee_lo(s,{y}),{unsigned});
                 ee_div(&s->lo1,&s->hi1,ee_hi(s,{x}),ee_hi(s,{y}),{unsigned});"
                ),
                a | b,
                0,
            ));
        }
        0x309 | 0x329 | 0x029 => {
            let unsigned = u32::from(k != 0x309);
            let add = u32::from(k == 0x029);
            return Ok(emit(
                format!(
                    "ee_mul(&s->lo0,&s->hi0,ee_lo(s,{x}),ee_lo(s,{y}),{unsigned},{add});
                 ee_mul(&s->lo1,&s->hi1,ee_hi(s,{x}),ee_hi(s,{y}),{unsigned},{add});
                 ee_pair(s,{d},(s->hi0<<32)|(u32)s->lo0,(s->hi1<<32)|(u32)s->lo1);"
                ),
                a | b,
                c,
            ));
        }
        0x389 => return pair(reg(y), reg(x)),
        0x3a9 => return pair(format!("ee_hi(s,{x})"), format!("ee_hi(s,{y})")),
        0x209 | 0x249 if x == 0 && y == 0 => {
            let name = if k == 0x209 { "hi" } else { "lo" };
            return pair(format!("s->{name}0"), format!("s->{name}1"));
        }
        0x229 | 0x269 if d == 0 && y == 0 => {
            let name = if k == 0x229 { "hi" } else { "lo" };
            return Ok(emit(
                format!("s->{name}0={};s->{name}1=ee_hi(s,{x});", reg(x)),
                a,
                0,
            ));
        }
        0x489 | 0x4a9 | 0x4c9 | 0x4e9 => {
            let op = match k {
                0x489 => "&",
                0x4c9 => "^",
                _ => "|",
            };
            let invert = if k == 0x4e9 { "~" } else { "" };
            return pair(
                format!("{invert}({}{op}{})", reg(x), reg(y)),
                format!("{invert}(ee_hi(s,{x}){op}ee_hi(s,{y}))"),
            );
        }
        _ => {}
    }
    // Snapshot all lanes before mutating the destination. Arithmetic is
    // performed wide to avoid C signed overflow, then narrowed to lane size.
    let n = match k {
        0x6e8 => 8,
        0x289 | 0x2a9 => 16,
        0x788 | 0x7c8 if x == 0 => 32,
        0x6e9 | 0x689 | 0x6a9 | 0x6c9 => 16,
        0x789 | 0x7a9 | 0x7c9 => 32,
        _ if f == 8 || f == 0x28 => match h >> 2 & 3 {
            0 => 32,
            1 => 16,
            2 => 8,
            _ => return Err(bad()),
        },
        _ if x == 0 && matches!(f, 0x34 | 0x36 | 0x37) => 16,
        _ if x == 0 && matches!(f, 0x3c | 0x3e | 0x3f) => 32,
        _ => return Err(bad()),
    };
    let expr = match k {
        0x008 | 0x108 | 0x208 => "a+b",
        0x048 | 0x148 | 0x248 => "a-b",
        0x088 | 0x188 | 0x288 => "sa>sb?m:0",
        0x0c8 | 0x1c8 => "sa>sb?a:b",
        0x0e8 | 0x1e8 => "sa<sb?a:b",
        0x0a8 | 0x1a8 | 0x2a8 => "a==b?m:0",
        0x128 => "i<4?a-b:a+b",
        0x289 => "ee_lane(s,(i&1)?x:y,n,(i>>1)+4*(i&1))",
        0x2a9 => "ee_lane(s,(i&1)?x:y,n,i&~1u)",
        0x788 if x == 0 => "((b&31)<<3)|((b&992)<<6)|((b&31744)<<9)|((b&32768)<<16)",
        0x7c8 if x == 0 => "((b>>3)&31)|((b>>6)&992)|((b>>9)&31744)|((b>>16)&32768)",
        0x408 | 0x508 | 0x608 => "ee_sat(sa+sb,n)",
        0x448 | 0x548 | 0x648 => "ee_sat(sa-sb,n)",
        0x428 | 0x528 | 0x628 => "a+b>m?m:a+b",
        0x468 | 0x568 | 0x668 => "a<b?0:a-b",
        0x068 | 0x168 if x == 0 => "ee_sat(sb<0?-sb:sb,n)",
        0x488 | 0x588 | 0x688 => "ee_lane(s,(i&1)?x:y,n,i/2)",
        0x4a8 | 0x5a8 | 0x6a8 => "ee_lane(s,(i&1)?x:y,n,i/2+64/n)",
        0x4c8 | 0x5c8 | 0x6c8 => "ee_lane(s,i<64/n?y:x,n,(i*2)%(128/n))",
        0x6e9 if x == 0 => "ee_lane(s,y,n,i&4)",
        0x6e8 => "ee_lane(s,(i+(s->ee_sa&15))<16?y:x,n,(i+s->ee_sa)&15)",
        0x689 | 0x789 if x == 0 => "ee_lane(s,y,n,(i&1)?i:(i^2))",
        0x6a9 | 0x7a9 if x == 0 => "ee_lane(s,y,n,(i%4==1||i%4==2)?(i^3):i)",
        0x6c9 if x == 0 => "ee_lane(s,y,n,i^3)",
        0x7c9 if x == 0 => "ee_lane(s,y,n,i<3?(i+1)%3:i)",
        _ if x == 0 && matches!(f, 0x34 | 0x3c) => "b<<shift",
        _ if x == 0 && matches!(f, 0x36 | 0x3e) => "b>>shift",
        _ if x == 0 && matches!(f, 0x37 | 0x3f) => "sb>>shift",
        _ => return Err(bad()),
    };
    let code = format!(
        "{{ u64 out[2]={{0,0}}; const u32 x={x},y={y},n={n},shift={h}&({n}-1);
        const u64 m=(UINT64_C(1)<<n)-1; (void)shift;
        for(u32 i=0;i<128/n;i++){{
            u64 a=ee_lane(s,x,n,i),b=ee_lane(s,y,n,i);
            i64 sa=ee_signed(a,n),sb=ee_signed(b,n); (void)sa;(void)sb;
            out[i*n/64] |= ((u64)({expr})&m)<<((i*n)&63);
        }} ee_pair(s,{d},out[0],out[1]); }}"
    );
    Ok(emit(code, a | b, c))
}

pub(super) fn vu(w: u32) -> Res<Step> {
    let (mode, t, x, d, f) = (
        (w >> 21) & 31,
        (w >> 16) & 31,
        (w >> 11) & 31,
        (w >> 6) & 31,
        w & 63,
    );
    let lanes = mode & 15;
    let ext = w & 2047;
    let bad = || format!("unsupported VU0 macro {w:#x}");
    if mode < 16 {
        if ext > 1 {
            return Err(bad());
        }
        return Ok(match mode {
            1 => emit(format!("ee_qmfc(s,{t},{x});"), 0, bits(t)),
            5 => emit(format!("ee_qmtc(s,{x},{t});"), bits(t), 0),
            2 if x < 16 => write(
                t,
                if x == 0 {
                    "0".into()
                } else {
                    format!("(u16)s->ee_vi[{x}]")
                },
                0,
            ),
            6 if x < 16 => emit(
                if x == 0 {
                    String::new()
                } else {
                    format!("s->ee_vi[{x}]=(u16){};", reg(t))
                },
                bits(t),
                0,
            ),
            // CTC2 vi16 modifies only the sticky status bits. Leave the
            // current flags supplied by the caller intact. CFC2 vi16 needs a
            // fresh runtime sample because MAC flag timing is not modeled.
            2 if x == 16 && ext == 0 => Step {
                flow: Flow::Service("ee.vu_status".into()),
                ..emit(format!("ee_read_vu_status(s,{t});"), 0, bits(t))
            },
            6 if x == 16 => emit(
                format!(
                    "s->ee_vu_status=(s->ee_vu_status&63u)|((u32){}&0xfc0u);",
                    reg(t)
                ),
                bits(t),
                0,
            ),
            2 if x == 18 => write(t, "s->ee_clip&0xffffffu".into(), 0),
            6 if x == 18 => emit(format!("s->ee_clip={}&0xffffffu;", reg(t)), bits(t), 0),
            2 if x == 20 => write(t, "s->ee_rand&0x7fffffu".into(), 0),
            6 if x == 20 => emit(format!("s->ee_rand={}&0x7fffffu;", reg(t)), bits(t), 0),
            2 if matches!(x, 21 | 22) => write(
                t,
                format!("ee_sx(ee_asu(s->ee_{}))", if x == 21 { "i" } else { "q" }),
                0,
            ),
            6 if matches!(x, 21 | 22) => emit(
                format!(
                    "s->ee_{}=ee_asf((u32){});",
                    if x == 21 { "i" } else { "q" },
                    reg(t)
                ),
                bits(t),
                0,
            ),
            _ => return Err(bad()),
        });
    }
    if lanes == 0 && matches!(f, 0x30..=0x32 | 0x34 | 0x35) && x < 16 && t < 16 {
        let vi = |r: u32| {
            if r == 0 {
                "0".into()
            } else {
                format!("s->ee_vi[{r}]")
            }
        };
        let (dst, v) = if f == 0x32 {
            (t, format!("{} + ({})", vi(x), ((d as i32) << 27) >> 27))
        } else if d < 16 {
            (
                d,
                format!(
                    "{} {} {}",
                    vi(x),
                    match f {
                        0x30 => "+",
                        0x31 => "-",
                        0x34 => "&",
                        _ => "|",
                    },
                    vi(t)
                ),
            )
        } else {
            return Err(bad());
        };
        return Ok(emit(
            if dst == 0 {
                String::new()
            } else {
                format!("s->ee_vi[{dst}]=(u16)({v});")
            },
            0,
            0,
        ));
    }
    if ext == 0x1ff && lanes == 14 {
        return Ok(emit(format!("ee_vclip(s,{x},{t});"), 0, 0));
    }
    if ext == 0x3fc && t < 16 && lanes < 4 {
        let c = if t == 0 {
            String::new()
        } else {
            format!("s->ee_vi[{t}]=(u16)ee_asu(ee_v(s,{x},{lanes}));")
        };
        return Ok(emit(c, 0, 0));
    }
    if ext == 0x3fd && x < 16 {
        let v = if x == 0 {
            "0".into()
        } else {
            format!("(i32)(i16)s->ee_vi[{x}]")
        };
        let c = if t == 0 {
            String::new()
        } else {
            format!("for(u32 i=0;i<4;++i)if(({lanes}u<<i)&8u)s->v[{t}][i]=ee_asf((u32){v});")
        };
        return Ok(emit(c, 0, 0));
    }
    if matches!(ext, 0x43c | 0x43d) && x == 0 {
        return Ok(emit(
            format!("ee_vrandom(s,{t},{lanes},{});", u32::from(ext == 0x43c)),
            0,
            0,
        ));
    }
    if matches!(ext, 0x43e | 0x43f) && t == 0 && lanes < 4 {
        let op = if ext == 0x43e { "=" } else { "^=" };
        return Ok(emit(
            format!("s->ee_rand{op}ee_asu(ee_v(s,{x},{lanes}))&0x7fffffu;"),
            0,
            0,
        ));
    }
    if matches!(ext, 0x3bc..=0x3bf) {
        let a = format!("ee_v(s,{x},{})", lanes & 3);
        let b = format!("ee_v(s,{t},{})", lanes >> 2);
        let c = match ext {
            0x3bc => format!("s->ee_q=ee_fdiv(s,{a},{b});"),
            0x3bd if x == 0 => format!("s->ee_q=sqrtf(fabsf({b}));"),
            0x3be => format!("s->ee_q=ee_fdiv(s,{a},sqrtf(fabsf({b})));"),
            0x3bf if x == 0 && t == 0 && lanes == 0 => "/* Q available synchronously */".into(),
            _ => return Err(bad()),
        };
        return Ok(emit(c, 0, 0));
    }
    if w == 0x4a0002ff {
        return Ok(emit(String::new(), 0, 0));
    }
    // Extended accumulator opcodes encode the ordinary op in fd and fn[1:0].
    let mut acc = false;
    let mut dest = d;
    let scale = 1u32 << [0, 4, 12, 15][(f & 3) as usize];
    let expr = match ext {
        0x13c..=0x13f => {
            dest = t;
            format!("(float)(i32)ee_asu(a)/{scale}.0f")
        }
        0x17c..=0x17f => {
            dest = t;
            format!("ee_asf(ee_trunc(a*{scale}.0f))")
        }
        0x1fd => {
            dest = t;
            "fabsf(a)".into()
        }
        0x33c => {
            dest = t;
            "a".into()
        }
        0x33d => {
            dest = t;
            format!("ee_v(s,{x},(i+1)&3)")
        }
        _ => {
            let op = if f < 0x30 {
                f
            } else if f >= 0x3c && d <= 11 {
                acc = true;
                d * 4 + (f & 3)
            } else {
                return Err(bad());
            };
            if acc && matches!(op, 0x10..=0x17 | 0x1d | 0x1f | 0x2b | 0x2f) {
                return Err(bad());
            }
            let b = match op {
                0..=0x1b => format!("ee_v(s,{t},{})", op & 3),
                0x1c | 0x20 | 0x21 | 0x24 | 0x25 if t == 0 => "s->ee_q".into(),
                0x1d..=0x1f | 0x22 | 0x23 | 0x26 | 0x27 if t == 0 => "s->ee_i".into(),
                0x28..=0x2f => format!("ee_v(s,{t},i)"),
                _ => return Err(bad()),
            };
            match op {
                0..=3 | 0x20 | 0x22 | 0x28 => format!("a+{b}"),
                4..=7 | 0x24 | 0x26 | 0x2c => format!("a-{b}"),
                8..=11 | 0x21 | 0x23 | 0x29 => format!("s->acc[i]+ee_fmul(a,{b})"),
                12..=15 | 0x25 | 0x27 | 0x2d => format!("s->acc[i]-ee_fmul(a,{b})"),
                16..=19 | 0x1d | 0x2b => format!("fmaxf(a,{b})"),
                20..=23 | 0x1f | 0x2f => format!("fminf(a,{b})"),
                0x18..=0x1c | 0x1e | 0x2a => format!("a*{b}"),
                0x2e if lanes == 14 => {
                    let m = format!("ee_fmul(ee_v(s,{x},(i+1)%3),ee_v(s,{t},(i+2)%3))");
                    if acc { m } else { format!("s->acc[i]-{m}") }
                }
                _ => return Err(bad()),
            }
        }
    };
    if !acc && dest == 0 {
        return Ok(emit(String::new(), 0, 0));
    }
    let out = if acc {
        "s->acc[i]".to_string()
    } else {
        format!("s->v[{dest}][i]")
    };
    let code=format!("{{ float result[4]={{0}};
        for(u32 i=0;i<4;i++)if(({lanes}u<<i)&8u){{ float a=ee_v(s,{x},i);(void)a;result[i]={expr}; }}
        for(u32 i=0;i<4;i++)if(({lanes}u<<i)&8u){{ {out}=result[i]; }} }}");
    Ok(emit(code, 0, 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ee_packed_and_control_fields() {
        let packed = (28u32 << 26) | (4 << 21) | (5 << 16) | (2 << 11);
        for k in [0x089, 0x0c9, 0x0e9, 0x289, 0x2a9, 0x309, 0x329, 0x029] {
            let s = mmi(packed | k).unwrap();
            assert_eq!((s.reads, s.writes), (bits(4) | bits(5), bits(2)));
        }
        assert!(mmi(packed | 0x349).is_err());
        assert!(mmi(packed | 0x788).is_err());
        let vu0 = 0x4a000000;
        assert!(vu(vu0 | (14 << 21) | 0x1ff).unwrap().c.contains("ee_vclip"));
        assert!(vu(vu0 | (15 << 21) | 0x1ff).is_err());
        assert!(
            vu(vu0 | (3 << 16) | 0x43c)
                .unwrap()
                .c
                .contains("ee_vrandom")
        );
        assert!(vu(vu0 | (16 << 16) | 0x3fc).is_err());
        assert!(vu(vu0 | (5 << 16) | 0x3fc).unwrap().c.contains("ee_vi[5]"));
    }
}

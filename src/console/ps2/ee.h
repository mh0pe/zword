/* EE successful-path helpers. Guest memory is little endian.
   Host binary32 is an approximation for COP1 and VU arithmetic. */
#include <math.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>
static inline u64 ee_sx(u32 x){return (u64)(i64)(i32)x;}
static inline u32 ee_asu(float x){u32 y;memcpy(&y,&x,4);return y;}
static inline float ee_asf(u32 x){float y;memcpy(&y,&x,4);return y;}
/* Explicit EABI register inputs, excluding stack arguments, aggregates and varargs. */
static inline void ee_args(CPU *s, const u64 *g, u32 ng,const float *f,u32 nf) {
    if(ng>8||nf>8){s->fault=1;return;}
    for(u32 i=0;i<ng;i++)s->r[4+i]=g[i];
    for(u32 i=0;i<nf;i++)s->ee_f[12+i]=ee_asu(f[i]);
}
static inline u64 ee_ret(CPU *s){return s->r[2];}
static inline float ee_fret(CPU *s){return ee_asf(s->ee_f[0]);}
static inline float ee_fdiv(CPU *s,float x,float y){
    /* Match Play!'s binary32 EE approximation. Zero and subnormal divisors
       saturate to finite max with the quotient sign, including signed zero.
       Do not take a memory fault or raise a host floating-point exception. */
    (void)s;
    u32 divisor=ee_asu(y);
    if(!(divisor&0x7f800000u))
        return ee_asf(0x7f7fffffu|((ee_asu(x)^divisor)&0x80000000u));
    return x/y;
}
static inline float ee_fmul(float x,float y){volatile float z=x*y;return z;}
static inline u32 ee_trunc(float x){
    if(!(x<2147483648.0f))return 0x7fffffffu;
    if(x<=-2147483648.0f)return 0x80000000u;
    return (u32)(i32)x;
}
static inline u32 ee_align(CPU *s,u32 a,u32 n){
    if(a&(n-1))s->fault=1;
    return a;
}
static inline void ee_store(CPU *s,u32 a,u64 v,u32 n){
    if(a&(n-1)){s->fault=1;return;}
    if(n==1)wr8(s,a,v);
    else if(n==2)wr16(s,a,v);
    else if(n==4)wr32(s,a,v);
    else wr64(s,a,v);
}
static inline void ee_lq(CPU *s,u32 d,u32 a){
    a&=~15u;
    u64 lo=rd64(s,a),hi=rd64(s,a+8);
    if(d&&!s->fault){s->r[d]=lo;s->hi[d]=hi;}
}
static inline void ee_sq(CPU *s,u32 t,u32 a){
    a&=~15u;
    if(!z_in(s,a,16))return;
    wr64(s,a,t?s->r[t]:0);wr64(s,a+8,t?s->hi[t]:0);
}
/* Left merges the bytes through a into the high end of the result.
   Right merges the bytes starting at a into the low end. */
static inline u64 ee_merge(CPU *s,u32 a,u64 v,u32 n,u32 left){
    u32 i=a&(n-1),start=left?0:i,end=left?i+1:n;
    for(u32 j=start;j<end;j++){
        u32 shift=8*(left?n-i-1+j:j-i);
        u64 byte=rd8(s,a-i+j);
        v=(v&~(UINT64_C(255)<<shift))|(byte<<shift);
    }
    /* LWR that replaces only part of a word preserves bits 32..63. */
    return n==4&&(left||!i)?ee_sx(v):v;
}
static inline void ee_split(CPU *s,u32 a,u64 v,u32 n,u32 left){
    u32 i=a&(n-1),start=left?0:i,end=left?i+1:n;
    for(u32 j=start;j<end;j++)
        wr8(s,a-i+j,(u8)(v>>(8*(left?n-i-1+j:j-i))));
}
static inline void ee_mul(u64 *lo,u64 *hi,u32 x,u32 y,u32 uns,u32 add){
    u64 p=uns?(u64)x*y:(u64)((i64)(i32)x*(i32)y);
    if(add)p+=(*hi<<32)|(u32)*lo;
    *lo=ee_sx((u32)p);*hi=ee_sx((u32)(p>>32));
}
static inline void ee_div(u64 *lo,u64 *hi,u32 x,u32 y,u32 uns){
    i64 a=(i32)x,b=(i32)y;
    if(!y){*lo=(!uns&&a<0)?1:UINT64_MAX;*hi=ee_sx(x);return;}
    *lo=ee_sx(uns?x/y:(u32)(a/b));*hi=ee_sx(uns?x%y:(u32)(a%b));
}
/* Read both source vectors before the first write, including broadcasts. */
static inline float ee_v(CPU *s,u32 reg,u32 i){
    return reg ? s->v[reg][i] : (i==3 ? 1.0f : 0.0f);
}
static inline void ee_vmem(CPU *s,u32 t,u32 a,u32 store){
    if((a&15u)||!z_in(s,a,16)){s->fault=1;return;}
    for(u32 i=0;i<4;i++){
        if(store)wr32(s,a+i*4,ee_asu(ee_v(s,t,i)));
        else {u32 v=rd32(s,a+i*4); if(t&&!s->fault)s->v[t][i]=ee_asf(v);}
    }
}
static inline u64 ee_lo(CPU *s,u32 r){return r?s->r[r]:0;}
static inline u64 ee_hi(CPU *s,u32 r){return r?s->hi[r]:0;}
static inline void ee_pair(CPU *s,u32 d,u64 lo,u64 hi){
    if(d){s->r[d]=lo;s->hi[d]=hi;}
}
static inline void ee_qmfc(CPU *s,u32 d,u32 v){
    u64 lo=ee_asu(ee_v(s,v,0))|((u64)ee_asu(ee_v(s,v,1))<<32);
    u64 hi=ee_asu(ee_v(s,v,2))|((u64)ee_asu(ee_v(s,v,3))<<32);
    ee_pair(s,d,lo,hi);
}
static inline void ee_qmtc(CPU *s,u32 v,u32 t){
    if(!v)return;
    for(u32 i=0;i<4;i++)
        s->v[v][i]=ee_asf((u32)((i<2?ee_lo(s,t):ee_hi(s,t))>>(32*(i&1))));
}
static inline u32 ee_signbits(u32 x){
    x ^= (x>>31)?UINT32_MAX:0u;
    u32 n=0;
    while(n<31 && !(x&0x40000000u)){ x<<=1; n++; }
    return n;
}
static inline u64 ee_lane(CPU *s,u32 r,u32 n,u32 i){
    return ((i*n<64?ee_lo(s,r):ee_hi(s,r))>>((i*n)&63))&((UINT64_C(1)<<n)-1);
}
static inline i64 ee_signed(u64 x,u32 n){
    u64 sign=UINT64_C(1)<<(n-1);
    return (i64)(x^sign)-(i64)sign;
}
static inline i64 ee_sat(i64 x,u32 n){
    i64 limit=INT64_C(1)<<(n-1);
    return x< -limit? -limit:x>=limit?limit-1:x;
}

/* R5900 level-1 exception boundary. Keep the original EPC and BD when
 * EXL is already set. The driver returns the nonzero cause to the host;
 * there is no fabricated handler or continuation after an exception. */
static inline void ee_exception(CPU *s,u32 code){
    if(!(s->ee_status&2u)){
        s->ee_epc=s->pc-(s->ee_bd?4u:0u);
        s->ee_cause=(s->ee_cause&0x7fffffffu)|(s->ee_bd?0x80000000u:0u);
    }
    s->ee_cause=(s->ee_cause&~0x7cu)|((code&31u)<<2);
    s->ee_status|=2u;
    s->fault=code;
}
static inline void ee_checked(CPU *s,u32 d,u64 x,u64 y,u32 wide,u32 sub){
    u64 result=sub?x-y:x+y,sign=UINT64_C(1)<<(wide?63:31);
    if((x^result)&(sub?(x^y):~(x^y))&sign){ee_exception(s,12);return;}
    if(d)s->r[d]=wide?result:ee_sx((u32)result);
}

/* CLIP shifts in six flags, newest pair x in the low two bits. Compare
 * magnitudes as raw EE fields so exponent 255 stays above exponent 254. */
static inline void ee_vclip(CPU *s,u32 fs,u32 ft){
    u32 limit=ee_asu(ee_v(s,ft,3))&0x7fffffffu;
    if(limit<0x800000u)limit=0x7fffffu;
    u32 flags=0;
    for(u32 i=0;i<3;i++){
        u32 v=ee_asu(ee_v(s,fs,i));
        if((v&0x7fffffffu)>limit)flags|=1u<<(2*i+(v>>31));
    }
    s->ee_clip=((s->ee_clip<<6)|flags)&0xffffffu;
}
static inline void ee_vrandom(CPU *s,u32 ft,u32 lanes,u32 step){
    u32 r=s->ee_rand&0x7fffffu;
    if(step){
        r=((r<<1)&0x7fffffu)|(((r>>22)^(r>>4))&1u);
        s->ee_rand=r;
    }
    if(ft)for(u32 i=0;i<4;i++)
        if((lanes<<i)&8u)s->v[ft][i]=ee_asf(0x3f800000u|r);
}

/* CFC2 vi16 cannot reuse a stale MAC/status sample. The external service
 * receives the prior 12 bits and must provide a fresh 12-bit response in
 * ee_vu_status. Even a callback that returns success without doing so fails.
 * Preserve any fault the service raised and never write the GPR on failure. */
static inline void ee_read_vu_status(CPU *s,u32 dst){
    u32 previous=s->ee_vu_status;
    s->ee_vu_status=UINT32_MAX;
    if(!s->service || s->service(s,"ee.vu_status",previous&4095u) ||
       s->fault || s->ee_vu_status>4095u){
        s->ee_vu_status=previous;
        if(!s->fault)s->fault=10;
        return;
    }
    if(dst)s->r[dst]=s->ee_vu_status;
}

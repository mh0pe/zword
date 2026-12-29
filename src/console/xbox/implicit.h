
// The first iteration was charged by zrun. A failed iteration leaves ESI,
// EDI and ECX at the faulting element, including for overlapping copies.
static inline u32 ix_string(CPU *s,u32 *budget,u32 k,u32 unit,u32 rep){
  u32 remain=rep?(u32)s->r[1]:1;
  u32 step=(s->flags&0x400u)?0u-unit:unit;
  u32 mask=UINT32_MAX>>(32-8*unit);
  while(remain) {
    u32 left=(u32)s->r[0]&mask;
    if(k==0||k==2||k==3) left=(u32)z_read(s,(u32)s->r[6],unit);
    if(s->fault)return s->fault;
    if(k<2) z_write(s,(u32)s->r[7],unit,left);
    else if(k==2) s->r[0]=((u32)s->r[0]&~mask)|left;
    else {
      u32 right=(u32)z_read(s,(u32)s->r[7],unit);
      if(s->fault)return s->fault;
      (void)ix_alu(s,left,right,unit*8,1);
    }
    if(s->fault)return s->fault;
    if(k==0||k==2||k==3) s->r[6]=(u32)s->r[6]+step;
    if(k!=2) s->r[7]=(u32)s->r[7]+step;
    if(!rep) break;
    s->r[1]=--remain;
    if(k>=3 && (!!(s->flags&64u)!=(rep==1)))break;
    if(remain) {
      if(!*budget)return s->fault=2;
      --*budget;
    }
  }
  return 0;
}
// One-operand MUL/IMUL. The destination is AX or the high:low pair
// DX:AX / EDX:EAX. Only OF/CF are defined by the ISA.
static inline void ix_mul(CPU *s,u32 src,u32 w,u32 sign) {
  u32 mask=UINT32_MAX>>(32-w), top=1u<<(w-1);
  u32 x=(u32)s->r[0]&mask, y=src&mask;
  i64 sx=(i64)(x^top)-top, sy=(i64)(y^top)-top;
  u64 p=sign?(u64)(sx*sy):(u64)x*y;
  u32 low=(u32)p&mask, high=(u32)(p>>w)&mask;
  u32 overflow=high!=((sign&&(low&top))?mask:0u);
  s->flags=(s->flags&~0x801u)|(overflow*0x801u);
  if(w==8) s->r[0]=((u32)s->r[0]&0xffff0000u)|((u32)p&65535u);
  else {
    s->r[0]=((u32)s->r[0]&~mask)|low;
    s->r[2]=((u32)s->r[2]&~mask)|high;
  }
}


#include <stdatomic.h>
static inline void ix_prefetch(CPU *s,u32 a,u32 locality) {
#if defined(__GNUC__) || defined(__clang__)
  if(!s->mem||a<s->base||a-s->base>=s->size)return;
  const u8 *p=s->mem+(a-s->base);
  switch(locality) {
    case 0: __builtin_prefetch(p,0,0);break;
    case 1: __builtin_prefetch(p,0,1);break;
    case 2: __builtin_prefetch(p,0,2);break;
    default: __builtin_prefetch(p,0,3);break;
  }
#else
  (void)s;(void)a;(void)locality;
#endif
}

// FPREM/FPREM1. remquol supplies the low three magnitude bits of the
// nearest quotient even when the full quotient cannot be represented as
// an integer. FPREM adjusts a rounded-away quotient towards zero.
static inline int ix_remainder(CPU *s,u32 nearest) {
  long double x=s->st[s->top], y=s->st[(s->top+1)&7];
  if(isnan(x)||isnan(y))return s->fault=9;
  if(isinf(x)||y==0.0L){
    // Invalid operation, including 0/0. A masked x87 invalid result is
    // the negative indefinite quiet NaN and leaves IE sticky.
    if(!(s->x87_control&1u))return s->fault=9;
    s->x87_status=(s->x87_status&~0x4700u)|1u;
    s->st[s->top]=copysignl(nanl(""),-1.0L);
    return 0;
  }
  if(isinf(y)){
    s->x87_status&=~0x4700u;
    return 0;
  }
  int d=x?ilogbl(x)-ilogbl(y):0;
  if(d>=64){
    // For a partial reduction Intel permits a step of 32 to 63 bits.
    // Preserve the exact remainder modulo y * 2^(D-32) and set C2.
    s->st[s->top]=fmodl(x,scalbnl(y,d-32));
    s->x87_status|=0x400u;
    return 0;
  }
  int quotient=0;
  long double v=remquol(x,y,&quotient);
  u32 q=quotient<0?0u-(u32)quotient:(u32)quotient;
  if(!nearest&&v!=0&&signbit(x)!=signbit(v)){
    v=fmodl(x,y);--q;
  }
  s->st[s->top]=v;
  s->x87_status=(s->x87_status&~0x4700u)|((q&4)<<6)|((q&1)<<9)|((q&2)<<13);
  return 0;
}
static inline u64 ix_fist(long double x,u32 mode,u32 bits){
  long double y=ix_round(x,mode),bound=scalbnl(1.0L,(int)bits-1);
  return y>=-bound&&y<bound?(u64)(i64)y:1ull<<(bits-1);
}
static inline u32 ix_cmpmask(float a,float b,u32 pred){
  int t;
  switch(pred&7u){
    case 0: t=(a==b);break;
    case 1: t=(a<b);break;
    case 2: t=(a<=b);break;
    case 3: t=isunordered(a,b);break;
    case 4: t=(a!=b);break;
    case 5: t=!(a<b);break;
    case 6: t=!(a<=b);break;
    default: t=!isunordered(a,b);break;
  }
  return t?UINT32_MAX:0;
}

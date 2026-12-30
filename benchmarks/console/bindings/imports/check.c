/* Exercise actual generated load and CALL cases. Never execute a kernel body. */
#include "replay.h"
#include <stdio.h>

enum { GOOD, OTHER_REGISTER, OTHER_SLOT, BOTH_OTHER, BAD_LINK, BAD_POP, REFUSE, NO_HANDLER, MODES };
enum { SP = 0x1fff000, MARK = 0x78676976 };
typedef struct {
    u32 load, load_end, site, resume, slot, token, reg, pop;
} Probe;

static const Probe *p;
static const char *service;
static unsigned mode, hits, transfers, violation, loads;
static u32 fallback;

#define CHECK(ok) do { if (!(ok)) { \
    fprintf(stderr,"site 0x%08x mode %u line %u failed: %s\n",p->site,mode,__LINE__,#ok); \
    return (int)(violation=__LINE__); \
} } while (0)

/* Observe the actual address and value used by the generated MOV. */
static void trace_load(const CPU *s, u32 pc, u32 address, u32 value) {
    if (pc!=p->load) return;
    ++loads;
    if (s->pc!=pc || address!=p->slot || value!=p->token) violation=__LINE__;
}

static int mock(CPU *s, const char *name, u32 slot) {
    ++hits;
    CHECK(!strcmp(name,service) && slot == p->slot);
    CHECK(s->pc == p->site && (u32)s->r[4] == SP-4 && rd32(s,SP-4) == p->resume);
    CHECK((u32)s->r[p->reg] == p->token && rd32(s,slot) == p->token);
    CHECK(rd32(s,SP) == MARK && rd32(s,SP+p->pop) == (MARK ^ p->pop));
    s->r[0] = MARK;
    s->r[4] = SP+p->pop+(mode==BAD_POP?4:0);
    if (mode==BAD_LINK) wr32(s,SP-4,p->resume+1);
    return mode==REFUSE;
}

static void trace(const CPU *s, u32 pc, u32 target, unsigned call, unsigned depth) {
    ++transfers;
    if (pc==p->site && call==1 && depth==2 && (u32)s->r[4]==SP-4) fallback=target;
}

static int exercise(u8 *memory, u32 length) {
    CPU state = {0}, *s = &state;
    s->mem = memory; s->size = length; s->r[4] = SP;
    const ZTrace tracer = {trace_load,trace,NULL};
    s->trace = &tracer;
    s->service = mode==NO_HANDLER ? NULL : mock;
    const ZModule *z = zmodule();
    CHECK(z && z->abi==1 && z->cpu_size==sizeof(CPU) && z->step && z->image);
    CHECK(!strcmp(z->image,"e7a6bdbbee7600be22c22e2098447dcb65731266721639d0e9b47be1bce1d508"));
    unsigned depth = 1;
    u32 budget = 8;
    s->pc = p->load;
    hits = transfers = fallback = violation = 0;
    CHECK(p->reg<8 && p->reg!=4 && p->pop<=128 && !(p->pop&3));
    CHECK(rd32(s,p->slot)==p->token);
    wr32(s,SP-4,0);
    for (u32 off=0; off<=p->pop; off+=4) wr32(s,SP+off,MARK^off);
    loads=0;
    CHECK(z->step(s,&depth,&budget)==1 && !s->fault && s->pc==p->load_end);
    CHECK(loads==1 && !violation);
    CHECK((u32)s->r[p->reg]==p->token && s->r[4]==SP && depth==1 && !hits && !transfers);

    /* The mismatch controls touch only the private register and RAM copies. */
    if (mode==OTHER_REGISTER || mode==BOTH_OTHER) s->r[p->reg]^=1;
    if (mode==OTHER_SLOT || mode==BOTH_OTHER) wr32(s,p->slot,p->token^1);
    const u32 dst=(u32)s->r[p->reg];
    s->pc=p->site;
    int rc=z->step(s,&depth,&budget);
    if (mode==OTHER_SLOT || mode==BOTH_OTHER) wr32(s,p->slot,p->token);
    CHECK(violation==0);
    if (mode==GOOD) {
        CHECK(rc==1 && !s->fault && hits==1 && transfers==0 && depth==1);
        CHECK(s->pc==p->resume && s->r[4]==SP+p->pop && s->r[0]==MARK);
        CHECK(rd32(s,SP-4)==p->resume);
    } else if (mode<=BOTH_OTHER) {
        CHECK(rc==1 && !s->fault && !hits && depth==2 && transfers==1);
        CHECK(fallback==dst && s->pc==dst && s->r[4]==SP-4 && rd32(s,SP-4)==p->resume);
    } else {
        CHECK(rc==10 && s->fault==10 && transfers==0);
        CHECK(hits==(mode==NO_HANDLER ? 0u : 1u));
    }
    return 0;
}

int check_import(u8 *memory, u32 length, const Probe *probe, const char *name) {
    p=probe;
    service=name;
    for (mode=0; mode<MODES; ++mode) {
        int rc=exercise(memory,length);
        if(rc)return rc;
    }
    return 0;
}

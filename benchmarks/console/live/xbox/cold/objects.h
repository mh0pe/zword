/* Only objects created by this runner are visible to the guest. */
enum { THREAD_TAG=0x100, THREAD_TYPE=0x80000103u };
typedef struct { u32 addr, refs; int priority; } ThreadObject;
static ThreadObject objects[17];

static ThreadObject *object_at(u32 addr) {
    for (unsigned i=0; i<17; i++)
        if (addr && objects[i].addr==addr) return &objects[i];
    return NULL;
}

static int object_service(CPU *s, ZXbox *x, const char *name) {
    u32 sp=s->r[4];
    if (!strcmp(name,"xboxkrnl!246:ObReferenceObjectByHandle:stdcall:12")) {
        if (!zx_ptr(s,sp,16)) return 1;
        ZXHandle *h=zx_handle(x,rd32(s,sp+4));
        u32 type=rd32(s,sp+8), out=rd32(s,sp+12);
        if (!h || h->kind!=THREAD_TAG || (type && type!=THREAD_TYPE)
            || !zx_out(s,out,4)) return 1;
        ThreadObject *t=object_at(h->owner);
        if (!t || t->refs==UINT32_MAX) return 1;
        wr32(s,out,t->addr);
        t->refs++;
        s->r[4]=sp+16;
        return zx_status(s,0);
    }
    if (!strcmp(name,"xboxkrnl!250:ObfDereferenceObject:fastcall:4")) {
        if (!zx_ptr(s,sp,4)) return 1;
        ThreadObject *t=object_at(s->r[1]);
        if (!t || !t->refs) return 1;
        t->refs--;
        s->r[4]=sp+4;
        return 0;
    }
    if (!strcmp(name,"xboxkrnl!143:KeSetBasePriorityThread:stdcall:8")) {
        if (!zx_ptr(s,sp,12)) return 1;
        ThreadObject *t=object_at(rd32(s,sp+4));
        i32 inc=(i32)rd32(s,sp+8);
        if (!t || inc < -16 || inc > 16) return 1;
        s->r[0]=(u32)t->priority;
        t->priority=inc;
        s->r[4]=sp+12;
        return 0;
    }
    if (!strcmp(name,"xboxkrnl!124:KeQueryBasePriorityThread:stdcall:4")) {
        if (!zx_ptr(s,sp,8)) return 1;
        ThreadObject *t=object_at(rd32(s,sp+4));
        if (!t) return 1;
        s->r[0]=(u32)t->priority;
        s->r[4]=sp+8;
        return 0;
    }
    return -1;
}

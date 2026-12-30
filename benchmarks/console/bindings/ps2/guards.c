/* Small native host for the ordinary generated EE single-step interface. */
#include "replay.h"
static CPU s;
static unsigned depth;
static u32 budget;
static unsigned char mem[0x1800000];

int load_image(const u8 *segment, u32 length) {
    const ZModule *z = zmodule();
    if (!z || z->abi != 1 || z->cpu_size != sizeof(CPU) || !z->step || !z->image ||
        strcmp(z->image, "be6573c1f4a5c4ec680545e5719e403855d244a995f7aa6bac63a885565a3e5d"))
        return 0;
    if (length != 5023108 - 0x100000) return 0;
    memcpy(mem + 0x100000, segment, length);
    return 1;
}
int unchanged(const u8 *segment, u32 length) {
    return length == 5023108 - 0x100000 && !memcmp(mem+0x100000, segment, length);
}
void start(u32 pc) {
    memset(&s, 0, sizeof s);
    s.pc = pc;
    s.mem = mem;
    s.size = sizeof mem;
    s.r[29] = 0x17e0000;
    depth = 1;
    budget = 256;
}
void poison_stack(void) {
    memset(mem+0x1600000, 0xa5, 0x200000);
}
void setreg(unsigned r, u32 value) { if (r && r<32) s.r[r] = value; }
u32 regval(unsigned r) { return r<32 ? s.r[r] : 0; }
u32 read_word(u32 a) { return rd32(&s,a); }
u32 step_pc(void) {
    int rc = zmodule()->step(&s, &depth, &budget);
    return rc==1 && !s.fault ? s.pc : 0;
}

#include "replay.h"

/* The input trace includes the starting registers and the state on arrival
 * at the stopping PC. No provider address is installed or executed. */
typedef struct { u32 pc, r[8]; } Snapshot;

int check_states(u8 *ram, u32 size, const Snapshot *trace, u32 n) {
    const ZModule *mod = zmodule();
    if (!mod || mod->abi != 1 || mod->cpu_size != sizeof(CPU) || n < 2)
        return -1;
    CPU cpu = {.mem = ram, .size = size, .pc = trace->pc};
    for (unsigned j = 0; j < 8; ++j)
        cpu.r[j] = trace->r[j];
    unsigned depth = 1;
    u32 budget = n + 8;
    for (u32 i = 1; i < n; ++i) {
        if (mod->step(&cpu, &depth, &budget) != 1 || cpu.fault ||
            cpu.pc != trace[i].pc || depth != 1)
            return i * 10;
        for (unsigned j = 0; j < 8; ++j)
            if ((u32)cpu.r[j] != trace[i].r[j])
                return i * 10 + j + 1;
    }
    return 0;
}

/* Repository-only smoke test, or link with guest.so and -DGUEST to
 * exercise the translated camera instruction that failed on update 262. */
#ifdef GUEST
#include "replay.h"
#else
#define Z_BIG 0
#include "cpu.h"
#include "ps2/ee.h"
#endif
#include <assert.h>
#include <fenv.h>
#include <stdio.h>

static void check(u32 x, u32 y, u32 expected) {
    CPU cpu = {0};
    cpu.pc = 0x134c94;
    cpu.ee_f[8] = x;
    cpu.ee_f[22] = y;
    feclearexcept(FE_ALL_EXCEPT);
#ifdef GUEST
    unsigned depth = 1;
    u32 budget = 2;
    const ZModule *module = zmodule();
    assert(module && module->abi == 1 && module->cpu_size == sizeof(CPU));
    assert(module->step(&cpu,&depth,&budget) == 1);
    assert(cpu.pc == 0x134c98);
#else
    cpu.ee_f[10] = ee_asu(ee_fdiv(&cpu,ee_asf(x),ee_asf(y)));
#endif
    assert(cpu.fault == 0 && cpu.ee_f[10] == expected);
    assert(cpu.ee_f[8] == x && cpu.ee_f[22] == y);
    assert(fetestexcept(FE_DIVBYZERO | FE_INVALID) == 0);
}

int main(void) {
    /* Quotient sign includes both inputs even for +/-0 and denormals. */
    for (u32 a=0; a<2; ++a) {
        for (u32 b=0; b<2; ++b) {
            u32 sign=(a^b)<<31;
            u32 x=a<<31, y=b<<31;
            check(x,y,sign|0x7f7fffffu);
            check(x|0x3f800000u,y,sign|0x7f7fffffu);
            check(x|0x3f800000u,y|1u,sign|0x7f7fffffu);
            check(x|0x3f800000u,y|0x007fffffu,sign|0x7f7fffffu);
            check(x|0x00800000u,y|0x00800000u,sign|0x3f800000u);
            check(x|0x40800000u,y|0x40000000u,sign|0x40000000u);
        }
    }
    puts("24 EE DIV.S cases passed");
}

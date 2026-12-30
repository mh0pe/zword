/* Use the same module identity, lifecycle and stepping checks as audit.py. */
#include "guards.c"
int poke(u32 address, u32 value) {
    if (address % 4 || address > sizeof(mem) - 4 || address < 0x4c9184) return 0;
    memcpy(mem + address, &value, 4);
    return 1;
}
int same_text(const u8 *segment, u32 length) {
    return length == 0x35de0 && !memcmp(mem + 0x100000, segment, length);
}

/* Host-side implementation of the public callback ABI for reader.py. */
int reader_copy(u32 addr, const u8 *data, u32 length) {
    if (addr < 0x1600000 || addr >= sizeof(mem) || length > sizeof(mem)-addr) return 0;
    memcpy(mem + addr, data, length);
    return 1;
}
void reader_start(u32 pc) {
    start(pc);
    budget = 100000;
}
int reader_return(u32 result) {
    if (depth <= 1) return 0;
    --depth;
    s.r[2] = result;
    s.pc = s.r[31];
    return 1;
}
const u8 *reader_data(u32 address) {
    if (address < 0x1600000 || address > sizeof(mem)-64) return NULL;
    return mem + address;
}

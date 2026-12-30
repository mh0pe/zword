/* Experimental host submission batching. Leave GPU work and guest timing
 * to the device model. Drain non-contiguous or non-ordinary packets, and
 * drain before register observation except the CPU write-combine barrier. */
static u32 pending_put, count_put;

static int submit_put(void){
    if(!count_put)return 1;
    count_put=0;
    return zxvk_write(gpu,NV_BASE+0x800040,4,pending_put) && consume(0,0);
}

static int regular(u32 from,u32 to){
    if(to<=from || to>=(64u<<20) || ((to|from)&3) || to-from>0x8000)return 0;
    while(from<to){
        u32 cmd;
        memcpy(&cmd,ram+from,4);
        u32 n=(cmd>>18)&2047,method=cmd&0x1ffc;
        if(!n || (cmd&0xa0030003) || method<=0x100 || (n+1)*4>to-from)return 0;
        from+=4*(n+1);
    }
    return from==to;
}

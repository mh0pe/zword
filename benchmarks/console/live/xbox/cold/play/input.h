/* Post SDL keyboard events at the normal display wait boundary. No state
 * function, dispatch slot, physics variable or instruction gets patched. */
static u32 pressed, last_key, play_frames;
static float read_float(u32 addr) {
    float x;
    memcpy(&x,ram+addr,4);
    return x;
}
static int keyboard(unsigned *depth) {
    u32 mode=rd32(&cpu,0x23b614), ball=rd32(&cpu,0x24c8ec), key=0;
    fprintf(stderr,"sample %u %x %.5g %u %x",frames,mode,(double)read_float(0x23b618),rd32(&cpu,0x23b61c),ball);
    if(ball>=0x800000 && ball<0xffff00)
        for(int i=0;i<6;i++)fprintf(stderr," %.9g",(double)read_float(ball+36+i*4));
    fprintf(stderr,"\n");
    switch(mode){
    case 0x211474: case 0x211408: case 0x211440: case 0x211250: case 0x2112b8:
    case 0x211328: case 0x21135c:
        if(frames>last_key+2 && rd32(&cpu,0x23b61c))key=40;
        break;
    case 0x211390:
        play_frames++;
        if(play_frames<=5)key=82;
        else if(play_frames>=7 && play_frames<=11)key=80;
        else if(play_frames>=15)halted=0x600800;
        break;
    }
    if(key==pressed || halted)return 1;
    u32 down=!pressed, code=pressed?pressed:key, ev=0x5201000;
    if(down)last_key=frames;
    pressed=down?code:0;
    memset(ram+ev,0,56);
    wr32(&cpu,ev,down?0x300:0x301);
    wr32(&cpu,ev+8,1);
    wr8(&cpu,ev+12,down);
    wr32(&cpu,ev+16,code);
    wr32(&cpu,ev+20,code==40?13:(1u<<30)|code);
    fprintf(stderr,"key %u %u %u\n",frames,code,down);
    suspended=cpu;
    active=17;irq_phase=3;
    irq_start(depth,0xfbae0,1,(u32[]){ev,0});
    return 1;
}

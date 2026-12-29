#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include "libretro.h"
typedef void *Handle;
extern Handle eglGetDisplay(void*),eglCreateContext(Handle,Handle,Handle,const int*),eglCreatePbufferSurface(Handle,Handle,const int*);
extern int eglInitialize(Handle,int*,int*),eglBindAPI(unsigned),eglChooseConfig(Handle,const int*,Handle*,int,int*),eglMakeCurrent(Handle,Handle,Handle,Handle),eglGetError();
extern retro_proc_address_t eglGetProcAddress(const char*);
extern void glReadPixels(int,int,int,int,int,int,void*),glFinish(void),glBindFramebuffer(unsigned,unsigned);
extern const char *glGetString(unsigned);
extern unsigned glGetError(void);
static struct retro_hw_render_callback *cb;
static uintptr_t framebuffer(void){return 0;}
static const char *here=".";
static int frame=0, videos=0;
static bool env(unsigned n,void *p){
 switch(n){
 case RETRO_ENVIRONMENT_GET_SYSTEM_DIRECTORY:
 case RETRO_ENVIRONMENT_GET_SAVE_DIRECTORY: *(const char**)p=here;return true;
 case RETRO_ENVIRONMENT_SET_HW_RENDER: cb=p;cb->get_current_framebuffer=framebuffer;cb->get_proc_address=eglGetProcAddress;printf("context requested %d %d.%d\n",cb->context_type,cb->version_major,cb->version_minor);return true;
 case RETRO_ENVIRONMENT_SET_PIXEL_FORMAT:
 case RETRO_ENVIRONMENT_SET_VARIABLES:
 case RETRO_ENVIRONMENT_SET_CONTROLLER_INFO:
 case RETRO_ENVIRONMENT_SET_INPUT_DESCRIPTORS:
 case RETRO_ENVIRONMENT_SET_GEOMETRY:return true;
 case RETRO_ENVIRONMENT_GET_VARIABLE_UPDATE: *(bool*)p=false;return true;
 case RETRO_ENVIRONMENT_GET_CAN_DUPE: *(bool*)p=true;return true;
 case RETRO_ENVIRONMENT_SET_MESSAGE:printf("message %s\n",((struct retro_message*)p)->msg);return true;
 case RETRO_ENVIRONMENT_GET_VARIABLE: ((struct retro_variable*)p)->value=NULL;return false;
 default: if(frame<3)printf("env %d\n",n);return false;
 }}
static void video(const void*p,unsigned w,unsigned h,size_t stride){
 videos++;
 if(videos<=4 || !(videos%30)){printf("frame=%d video=%d w=%u h=%u\n",frame,videos,w,h);
 if(w&&h&&w<=2048&&h<=2048){unsigned char*buf=malloc(w*h*4);
 glFinish();glBindFramebuffer(0x8d40,0);glReadPixels(0,0,w,h,0x1908,0x1401,buf);printf("read error=%x\n",glGetError());
 char name[80];sprintf(name,"f%04d.%ux%u.rgba",videos,w,h);
 FILE*f=fopen(name,"wb");fwrite(buf,w*h,4,f);fclose(f);free(buf);}
 }}
static void poll(void){}
static int16_t input(unsigned port,unsigned dev,unsigned idx,unsigned id){return port==0 && dev==RETRO_DEVICE_JOYPAD && ((id==RETRO_DEVICE_ID_JOYPAD_B && frame>=5 && frame<=10) || (id==RETRO_DEVICE_ID_JOYPAD_UP && frame>=290 && frame<=340) || (id==RETRO_DEVICE_ID_JOYPAD_LEFT && frame>=360 && frame<390));}
static size_t audio(const int16_t*p,size_t n){return n;}
static void sample(int16_t a,int16_t b){}
#define check(X) if(!(X)){fprintf(stderr,"fail %s %x\n",#X,eglGetError());exit(1);}
int main(int argc,char**argv){
 setbuf(stdout,NULL);setbuf(stderr,NULL);
 Handle d=eglGetDisplay(NULL),cfg;int a,b,n;
 check(eglInitialize(d,&a,&b));check(eglBindAPI(0x30a2));
 check(eglChooseConfig(d,(int[]){0x3033,1,0x3040,8,0x3024,8,0x3023,8,0x3022,8,0x3021,8,0x3038},&cfg,1,&n)&&n);
 Handle s=eglCreatePbufferSurface(d,cfg,(int[]){0x3057,2048,0x3056,2048,0x3038});check(s);
 Handle ctx=eglCreateContext(d,cfg,0,(int[]){0x3098,4,0x30fb,5,0x30fd,1,0x3038});check(ctx);check(eglMakeCurrent(d,s,s,ctx));printf("GL %s, %s\n",glGetString(0x1f02),glGetString(0x1f01));
 retro_set_environment(env);retro_set_video_refresh(video);retro_set_input_poll(poll);retro_set_input_state(input);
 retro_set_audio_sample_batch(audio);retro_set_audio_sample(sample);
 retro_init();struct retro_system_info info={0};retro_get_system_info(&info);
 printf("core %s %s %s\n",info.library_name,info.library_version,info.valid_extensions);
 const struct retro_game_info g={.path=argv[1]};
 if(!retro_load_game(&g)){puts("load failed");return 2;}
 printf("loaded %s\n",argv[1]);
 if(cb)cb->context_reset();printf("reset done\n");
 int count=argc>2?atoi(argv[2]):180;
 for(frame=0;frame<count;frame++){retro_run();
 if(frame==0||frame==29||frame==count-1){
 size_t sz=retro_get_memory_size(RETRO_MEMORY_SYSTEM_RAM);uint8_t *m=retro_get_memory_data(RETRO_MEMORY_SYSTEM_RAM);printf("RAM %zu %p\n",sz,m);
 if(m&&sz){char name[80];sprintf(name,"ram%d.bin",frame);FILE*f=fopen(name,"wb");fwrite(m,1,sz,f);fclose(f);}
 }}
 printf("completed %d frames, %d video callbacks\n",frame,videos);
 retro_unload_game();retro_deinit();extern void counts(void);counts();return 0;
}
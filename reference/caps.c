#include <stdio.h>
#include <string.h>
#include <rutabaga_gfx/rutabaga_gfx_ffi.h>
#define CHECK(e) do {int r=(e); if(r){fprintf(stderr,"%s failed %d\n",#e,r);return 1;}}while(0)
static void fence(uint64_t u,const struct rutabaga_fence* f){}
int main(int argc,char**argv){
 setbuf(stdout,NULL);
 struct rutabaga *rt=NULL;
 struct rutabaga_builder b={0};
 b.wsi=RUTABAGA_WSI_SURFACELESS;
 b.fence_cb=fence;
 b.capset_mask=argc==1?((1ULL<<8)|(1ULL<<9)):0;
 printf("mask %llu\n",(unsigned long long)b.capset_mask);
 CHECK(rutabaga_init(&b,&rt));
 uint32_t count=0;CHECK(rutabaga_get_num_capsets(rt,&count));
 printf("count %u\n",count);
 if(count>32)return 3;
 unsigned seen=0;
 for(unsigned i=0;i<count;i++){
  uint32_t id=0,v=0,size=0;
  CHECK(rutabaga_get_capset_info(rt,i,&id,&v,&size));
  printf("cap %u v%u size %u\n",id,v,size);
  if(id>=32 || size>1048576 || (seen & (1u<<id)))return 4;
  seen|=1u<<id;
  if(size){
   uint8_t *bytes=calloc(size,1);
   if(!bytes)return 5;
   CHECK(rutabaga_get_capset(rt,id,v,bytes,size));
   free(bytes);
  }
 }
 if((seen&768)!=b.capset_mask)return 6;
 if(argc==1)for(int id=8;id<=9;id++){
   CHECK(rutabaga_context_create(rt,id,id,"sdk",3));
   printf("context %d created\n",id);
   CHECK(rutabaga_context_destroy(rt,id));
 }
 CHECK(rutabaga_finish(&rt));puts("finish ok");return 0;
}
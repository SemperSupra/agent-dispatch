#include <android/binder_parcel.h>
#include <android/binder_ibinder.h>
// Standalone platform test linked against the reference guest platform library.
extern "C" binder_exception_t AServiceManager_addService(AIBinder*, const char*);
extern "C" AIBinder* AServiceManager_checkService(const char*);
extern "C" void ABinderProcess_startThreadPool();
#include <stdio.h>
#include <unistd.h>
#include <string.h>
static const char* name="test.ref.lifecycle";
static void* create(void* p){return p;}
static void destroy(void*){}
static binder_status_t tx(AIBinder*,transaction_code_t code,const AParcel* in,AParcel* out){
 int32_t n=0;
 if(code!=1||AParcel_readInt32(in,&n)!=STATUS_OK)return STATUS_BAD_VALUE;
 return AParcel_writeInt32(out,n+7);
}
int main(int argc,char** argv){
 setbuf(stdout,nullptr);
 auto cls=AIBinder_Class_define("test.ref.ILifecycle",create,destroy,tx);
 if(argc==2 && !strcmp(argv[1],"serve")){
  auto b=AIBinder_new(cls,nullptr);
  auto r=AServiceManager_addService(b,name);
  printf("ADD %d PID %d\n",int(r),getpid());
  if(r!=EX_NONE)return 2;
  ABinderProcess_startThreadPool();
  sleep(7);
  return 0;
 }
 auto sf=AServiceManager_checkService("SurfaceFlinger");
 if(!sf||AIBinder_ping(sf)!=STATUS_OK)return 3;
 puts("SF_PING_OK");
 if(argc==1)return 0;
 auto request=[&](AIBinder* b,int n){
  if(!b||!AIBinder_associateClass(b,cls))return false;
  AParcel *in=nullptr,*out=nullptr;
  int32_t result=0;
  if(AIBinder_prepareTransaction(b,&in)||AParcel_writeInt32(in,n)||AIBinder_transact(b,1,&in,&out,0)||AParcel_readInt32(out,&result))return false;
  AParcel_delete(out);
  return result==n+7;
 };
 auto old=AServiceManager_checkService(name);
 if(!request(old,11))return 4;
 puts("FIRST_OK");
 for(int i=0;i<100 && AIBinder_ping(old)==STATUS_OK;i++)usleep(100000);
 if(AIBinder_ping(old)!=STATUS_DEAD_OBJECT)return 5;
 puts("STALE_OK");
 for(int i=0;i<100;i++){
  auto fresh=AServiceManager_checkService(name);
  if(fresh && fresh!=old && request(fresh,31)){puts("RECOVERY_OK");return 0;}
  usleep(100000);
 }
 return 6;
}
// Adapted from public AD 2a00725504ffed1a0bd320c4faf579e976be2ed8 B02P
#include <linux/android/binder.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <inttypes.h>
#include <string.h>
#define report(...) dprintf(1,__VA_ARGS__)
#define NODE "/dev/bfs/m2-test"
static uint32_t challenge;
#define RPC_WORD challenge
#define RPC_XOR UINT32_C(0x39ac10f2)
struct rpc_io { int fd; unsigned char *map; };
static int rpc_open(struct rpc_io *io,const char *path){
  io->fd=open(path,O_RDWR|O_CLOEXEC);
  if(io->fd<0)return -1;
  io->map=mmap(NULL,128*1024,PROT_READ,MAP_PRIVATE|MAP_NORESERVE,io->fd,0);
  if(io->map==MAP_FAILED){close(io->fd);return -1;}
  return 0;
}
static int rpc_rw(int fd,const void *w,size_t wn,void *r,size_t rn,size_t *got){
  struct binder_write_read b={0};
  b.write_size=wn;b.write_buffer=(uintptr_t)w;b.read_size=rn;b.read_buffer=(uintptr_t)r;
  int rc;
  do{rc=ioctl(fd,BINDER_WRITE_READ,&b);}while(rc<0&&errno==EINTR);
  if(rc||b.write_consumed!=wn||b.read_consumed>rn)return -1;
  if(got)*got=b.read_consumed;
  return 0;
}
static int rpc_send(struct rpc_io *io,uint32_t cmd,struct binder_transaction_data *t){
  unsigned char b[sizeof(cmd)+sizeof(*t)];
  memcpy(b,&cmd,sizeof cmd);memcpy(b+sizeof cmd,t,sizeof *t);
  return rpc_rw(io->fd,b,sizeof b,NULL,0,NULL);
}
static int rpc_free(struct rpc_io *io,binder_uintptr_t ptr){
  uint32_t cmd=BC_FREE_BUFFER;unsigned char b[sizeof cmd+sizeof ptr];
  memcpy(b,&cmd,sizeof cmd);memcpy(b+sizeof cmd,&ptr,sizeof ptr);
  return rpc_rw(io->fd,b,sizeof b,NULL,0,NULL);
}
static int rpc_read(struct rpc_io *io,uint32_t wanted,struct binder_transaction_data *t){
  unsigned char buf[1024];
  for(int round=0;round<24;round++){
    size_t n=0;if(rpc_rw(io->fd,NULL,0,buf,sizeof buf,&n))return -1;
    size_t p=0;
    while(p+sizeof(uint32_t)<=n){
      uint32_t cmd;memcpy(&cmd,buf+p,sizeof cmd);p+=sizeof cmd;
      size_t len=_IOC_SIZE(cmd);if(len>n-p)return -2;
      if(cmd==wanted){
        if(wanted==BR_TRANSACTION||wanted==BR_REPLY){
          if(len!=sizeof *t)return -3;
          memcpy(t,buf+p,sizeof *t);
        }
        return 0;
      }
      if(cmd==BR_DEAD_REPLY||cmd==BR_FAILED_REPLY||cmd==BR_ERROR)return cmd==BR_DEAD_REPLY||cmd==BR_FAILED_REPLY?1:-4;
      p+=len;
    }
    if(p!=n)return -5;
  }
  return -6;
}
static int rpc_value(struct rpc_io *io,const struct binder_transaction_data *t,uint32_t *value){
  uintptr_t a=(uintptr_t)t->data.ptr.buffer,lo=(uintptr_t)io->map;
  if(t->data_size!=sizeof *value||t->offsets_size!=0||a<lo||a-lo>128*1024-sizeof *value)return -1;
  memcpy(value,(void*)a,sizeof *value);return 0;
}
static void rpc_server(int ready){
  alarm(10);struct rpc_io io;
  if(rpc_open(&io,NODE))_exit(20);
  int arg=0;if(ioctl(io.fd,BINDER_SET_CONTEXT_MGR,&arg))_exit(21);
  uint32_t enter=BC_ENTER_LOOPER;
  if(rpc_rw(io.fd,&enter,sizeof enter,NULL,0,NULL))_exit(27);
  if(write(ready,"r",1)!=1)_exit(22);
  close(ready);struct binder_transaction_data t={0};uint32_t val=0;
  int rc=rpc_read(&io,BR_TRANSACTION,&t);
  if(rc||rpc_value(&io,&t,&val)||val!=RPC_WORD||t.code!=77||t.sender_pid<=0||t.sender_pid==getpid())_exit(23);
  report("HOS_B02P_RPC_SERVER self=%ld peer=%ld code=%u value=%08x\n",(long)getpid(),(long)t.sender_pid,t.code,val);
  if(rpc_free(&io,t.data.ptr.buffer))_exit(24);
  uint32_t reply=val^RPC_XOR;memset(&t,0,sizeof t);t.data_size=sizeof reply;t.data.ptr.buffer=(uintptr_t)&reply;
  if(rpc_send(&io,BC_REPLY,&t))_exit(25);
  if(rpc_read(&io,BR_TRANSACTION_COMPLETE,&t))_exit(26);
  munmap(io.map,128*1024);close(io.fd);_exit(0);
}
static void rpc_client(int negative){
  alarm(10);struct rpc_io io;
  if(rpc_open(&io,NODE))_exit(30);
  uint32_t val=RPC_WORD;struct binder_transaction_data t={0};
  t.code=77;t.target.handle=0;t.data_size=sizeof val;t.data.ptr.buffer=(uintptr_t)&val;
  if(rpc_send(&io,BC_TRANSACTION,&t))_exit(31);
  int rc=rpc_read(&io,BR_REPLY,&t);
  if(negative){
    if(rc!=1)_exit(32);
    report("HOS_B02P_RPC_MISSING_CONTEXT=REFUSED\n");
  }else{
    uint32_t reply=0;if(rc||rpc_value(&io,&t,&reply)||reply!=(RPC_WORD^RPC_XOR))_exit(33);
    report("HOS_B02P_RPC_CLIENT self=%ld value=%08x\n",(long)getpid(),reply);
    if(rpc_free(&io,t.data.ptr.buffer))_exit(34);
  }
  munmap(io.map,128*1024);close(io.fd);_exit(0);
}
static int rpc_wait(pid_t p){
  int st=0;if(p<=0)return -1;
  if(waitpid(p,&st,0)!=p)return -1;
  return WIFEXITED(st)?WEXITSTATUS(st):128+(WIFSIGNALED(st)?WTERMSIG(st):0);
}

int main(void){
    if(access(NODE,F_OK))return errno==ENOENT?61:62;
    alarm(7);
    for(int epoch=1;epoch<=2;epoch++){
        challenge=100*epoch+getpid();
        int syncfd[2];if(pipe(syncfd))return 40;
        pid_t server=fork();
        if(server<0)return 41;
        if(!server){close(syncfd[0]);rpc_server(syncfd[1]);_exit(90);}
        close(syncfd[1]);char ready=0;
        if(read(syncfd[0],&ready,1)!=1||ready!='r')return 42;
        close(syncfd[0]);
        pid_t client=fork();if(client<0)return 43;
        if(!client){rpc_client(0);_exit(91);}
        int c=rpc_wait(client),s=rpc_wait(server);
        if(c||s)return 44;
        pid_t neg=fork();if(neg<0)return 45;
        if(!neg){rpc_client(1);_exit(92);}
        int n=rpc_wait(neg);
        report("M2C epoch=%d parent=%d server=%d client=%d challenge=%u absent_rc=%d\n",epoch,getpid(),server,client,challenge,n);
        if(n)return 46;
    }
    return 0;
}

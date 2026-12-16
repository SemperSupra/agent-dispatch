#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#ifdef __ANDROID__
#include <pthread.h>
#include <dlfcn.h>
static void *answer(void *p){return p;}
int main(void){
    int fd=open("/dev/bfs/m2-test",O_RDWR|O_CLOEXEC);
    if(fd<0) return errno==ENOENT?61:62;
    struct binder_version v={0};
    if(ioctl(fd,BINDER_VERSION,&v)||v.protocol_version!=8)return 63;
    close(fd);
    printf("M2:ANDROID_BINDER %d\n",v.protocol_version);
    pthread_t t; void *result=NULL; int token=42;
    Dl_info info;
    if(!dladdr((void*)getpid,&info)|| !strstr(info.dli_fname,"libc.so")) return 21;
    if(!getauxval(AT_BASE)||getauxval(AT_PAGESZ)!=4096) return 22;
    if(pthread_create(&t,NULL,answer,&token)||pthread_join(t,&result)||result!=&token) return 23;
    printf("M2:PIE api=%d libc=%s pages=4096 base=present thread=42\n",__ANDROID_API__,info.dli_fname);
    FILE *f=fopen("/proc/self/maps","r"); if(!f)return 24;
    char buf[512]; int linker=0,libc=0;
    while(fgets(buf,sizeof buf,f)){
        if(!strstr(buf,"r-xp"))continue;
        if(strstr(buf,"/linker64"))linker++;
        else if(strstr(buf,"/libc.so"))libc++;
        else continue;
        printf("M2:MAP %s",buf);
    }
    fclose(f);
    return linker==1&&libc==1?0:25;
}
#else
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <linux/android/binderfs.h>
#include <sys/sysmacros.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <linux/android/binder.h>
static int trial(const char *file){
    int st;
    pid_t pid=fork();
    if(pid==0){alarm(8);execl(file,file,(char*)NULL);_exit(errno==ENOENT?77:98);}
    if(pid<1||waitpid(pid,&st,0)!=pid)return 99;
    int rc=WIFEXITED(st)?WEXITSTATUS(st):128+WTERMSIG(st);
    printf("M2:EXIT %s %d\n",file,rc);return rc;
}
int main(void){
    if(getpid()!=1)return 125;
    setbuf(stdout,NULL);
    printf("M2:PROC %d\n",mount("proc","/proc","proc",0,NULL));
    printf("M2:SYS %d\n",mount("sysfs","/sys","sysfs",0,NULL));
    mkdir("/dev/bfs",0755);
    int m=mount("binder","/dev/bfs","binder",0,NULL);
    int ctl=open("/dev/bfs/binder-control",O_RDWR|O_CLOEXEC);
    int before=trial("/system/bin/probe");
    struct binderfs_device req={.name="m2-test"};
    int add=ioctl(ctl,BINDER_CTL_ADD,&req);
    struct stat st;
    int match=!stat("/dev/bfs/m2-test",&st)&&S_ISCHR(st.st_mode)&&major(st.st_rdev)==req.major&&minor(st.st_rdev)==req.minor;
    int fd=open("/dev/bfs/m2-test",O_RDWR|O_CLOEXEC);
    struct binder_version v={0};
    int ret=ioctl(fd,BINDER_VERSION,&v);
    printf("M2:BINDER mount=%d add=%d identity=%d rc=%d version=%d\n",m,add,match,ret,v.protocol_version);
    if(fd>=0)close(fd);
    int a=trial("/system/bin/probe"),b=trial("/system/bin/missing"),c=trial("/system/bin/probe");
    printf("M2:DONE %d %d %d\n",a,b,c);
    int removed=unlink("/dev/bfs/m2-test");
    int after=trial("/system/bin/probe");
    if(ctl>=0)close(ctl);
    printf("M2:LIFETIME before=%d removed=%d after=%d unmount=%d\n",before,removed,after,umount("/dev/bfs"));
    sync();reboot(RB_POWER_OFF);for(;;)pause();
}
#endif

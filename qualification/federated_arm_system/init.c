/* Deliberately minimal native ARM init for a synthetic, NIC-free machine. */
#define _GNU_SOURCE
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int command(const char *arg1,const char *arg2,const char *arg3) {
    pid_t p=fork();
    if (p<0) return 126;
    if (!p) {
        char *const argv[]={"/bin/busybox",(char*)arg1,(char*)arg2,(char*)arg3,NULL};
        execv(argv[0],argv);
        perror("exec");_exit(127);
    }
    int status;
    if (waitpid(p,&status,0)!=p || !WIFEXITED(status)) return 126;
    return WEXITSTATUS(status);
}
int main(void) {
    struct utsname u;
    if (uname(&u)) return 1;
    printf("ARM_NATIVE machine=%s kernel=%s\n",u.machine,u.release);fflush(stdout);
    int proc=mount("proc","/proc","proc",0,NULL);
    int sys=mount("sysfs","/sys","sysfs",0,NULL);
    printf("ARM_MOUNTS proc=%d sys=%d\n",proc,sys);fflush(stdout);
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    struct ifreq i={0};strcpy(i.ifr_name,"lo");
    int lo=-1;
    if(fd>=0 && ioctl(fd,SIOCGIFFLAGS,&i)==0) {
        i.ifr_flags|=IFF_UP;lo=ioctl(fd,SIOCSIFFLAGS,&i);
    }
    if(fd>=0)close(fd);
    printf("ARM_LOOPBACK up=%d\n",lo);fflush(stdout);
    int help=command("nc","--help",NULL);
    printf("ARM_TARGET_HELP exit=%d\n",help);fflush(stdout);
    int refusal=command("nc","127.0.0.1","29491");
    printf("ARM_TARGET_CLOSED_PORT exit=%d\n",refusal);fflush(stdout);
    printf("ARM_RETIRE\n");fflush(stdout);
    sync();reboot(RB_POWER_OFF);
    for(;;)pause();
}

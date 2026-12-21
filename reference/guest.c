#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/reboot.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <virtgpu_drm.h>
int main(void){
 setbuf(stdout,NULL);
 mount("devtmpfs","/dev","devtmpfs",0,NULL);
 mount("proc","/proc","proc",0,NULL);
 mount("sysfs","/sys","sysfs",0,NULL);
 char name[256];
 FILE *mods=fopen("/modules","r");
 while(mods&&fgets(name,sizeof(name),mods)){
  name[strcspn(name,"\n")]=0;
  int f=open(name,O_RDONLY);
  if(f<0||syscall(SYS_finit_module,f,"",0)<0)printf("module %s errno %d\n",name,errno);
  close(f);
 }
 int fd=-1;
 for(int k=0;k<100&&fd<0;k++){
  fd=open("/dev/dri/renderD128",O_RDWR);
  if(fd<0)fd=open("/dev/dri/card0",O_RDWR);
  if(fd<0)usleep(100000);
 }
 printf("DRM fd %d\n",fd);
 int ok=0;
 for(unsigned id=8;id<=9;id++){
  uint8_t bytes[16]={0};
  struct drm_virtgpu_get_caps c={.cap_set_id=id,.cap_set_ver=0,.addr=(uintptr_t)bytes,.size=sizeof(bytes)};
  errno=0;
  int rc=ioctl(fd,DRM_IOCTL_VIRTGPU_GET_CAPS,&c);
  printf("GUEST_CAP %u rc %d errno %d data ",id,rc,errno);
  for(unsigned j=0;j<sizeof(bytes);j++)printf("%02x",bytes[j]);
  puts("");
  if(!rc)ok++;
 }
 printf("CAP_COUNT %d\n",ok);
 reboot(RB_POWER_OFF);
 for(;;)pause();
}
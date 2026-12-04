/* Synthetic state record on exactly one disposable virtual block device. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define RECORD 4096
#define DISK (1024*1024)
static const unsigned char magic[8]={'S','Y','N','S','T','0','0','1'};
static char role;
static const char *phase;
static int fd;
static unsigned char current[RECORD];

static void encode(unsigned char *out,char r,unsigned rev,unsigned value) {
    memset(out,0,RECORD);
    memcpy(out,magic,sizeof(magic));
    out[8]=(unsigned char)r;out[9]=(unsigned char)rev;out[10]=(unsigned char)value;
}
static const char *classify(const unsigned char *b) {
    unsigned char expected[RECORD]={0};
    if (!memcmp(b,expected,RECORD)) return "EMPTY";
    if (memcmp(b,magic,8) || (b[8]!='a' && b[8]!='b') ||
        b[9]<1 || b[9]>3 || b[10]<1 || b[10]>3) return "CORRUPT";
    encode(expected,(char)b[8],b[9],b[10]);
    if (memcmp(b,expected,RECORD)) return "CORRUPT";
    if (b[8]!=(unsigned char)role) return "WRONG_ROLE";
    return "VALID";
}
static int read_record(unsigned char *b) {
    return pread(fd,b,RECORD,0)==RECORD;
}
static const char *apply(unsigned rev,unsigned value) {
    const char *status=classify(current);
    if (strcmp(status,"EMPTY") && strcmp(status,"VALID")) return status;
    if (!strcmp(status,"VALID")) {
        if (rev<current[9]) return "STALE";
        if (rev==current[9]) return value==current[10]?"DUPLICATE":"CONFLICT";
    }
    unsigned char next[RECORD],observed[RECORD];
    encode(next,role,rev,value);
    if (pwrite(fd,next,RECORD,0)!=RECORD || fsync(fd) ||
        !read_record(observed) || memcmp(next,observed,RECORD)) return "IO_ERROR";
    memcpy(current,observed,RECORD);
    return "APPLIED";
}
static int check(const char *control,const char *observed,const char *expected) {
    printf("STATE_CONTROL role=%c phase=%s control=%s result=%s expected=%s\n",
           role,phase,control,observed,expected);
    fflush(stdout);
    return !strcmp(observed,expected);
}
static int exact(unsigned rev,unsigned value) {
    unsigned char expected[RECORD],observed[RECORD];
    encode(expected,role,rev,value);
    return read_record(observed) && !memcmp(expected,observed,RECORD);
}
int main(int argc,char **argv) {
    if (argc!=3 || (strcmp(argv[1],"a") && strcmp(argv[1],"b"))) return 2;
    role=argv[1][0];phase=argv[2];
    fd=open("/dev/vda",O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    uint64_t size=0;
    if (fd<0 || ioctl(fd,BLKGETSIZE64,&size) || size!=DISK || !read_record(current)) {
        perror("state admission");return 3;
    }
    int ok=1;
    if (!strcmp(phase,"seed")) {
        ok &= check("initial",classify(current),"EMPTY");
        if (ok) {
            unsigned value=role=='a'?1:2;
            ok &= check("apply",apply(2,value),"APPLIED");
            ok &= check("duplicate",apply(2,value),"DUPLICATE");
            ok &= check("conflict",apply(2,value==1?2:1),"CONFLICT");
            ok &= check("stale",apply(1,3),"STALE");
            ok &= check("exact",exact(2,value)?"MATCH":"MISMATCH","MATCH");
        }
    } else if (!strcmp(phase,"resume")) {
        unsigned value=role=='a'?1:2;
        ok &= check("prior",exact(2,value)?"MATCH":"MISMATCH","MATCH");
        if (ok && role=='a') ok &= check("advance",apply(3,3),"APPLIED");
        if (ok && role=='b') ok &= check("replay",apply(2,value),"DUPLICATE");
        ok &= check("exact",exact(role=='a'?3:2,role=='a'?3:2)?"MATCH":"MISMATCH","MATCH");
    } else if (!strcmp(phase,"verify")) {
        ok &= check("persisted",exact(role=='a'?3:2,role=='a'?3:2)?"MATCH":"MISMATCH","MATCH");
    } else if (!strcmp(phase,"reject")) {
        unsigned char before[RECORD],after[RECORD];memcpy(before,current,RECORD);
        const char *expected=role=='a'?"WRONG_ROLE":"CORRUPT";
        ok &= check("admission",classify(current),expected);
        ok &= check("apply_denied",apply(3,3),expected);
        ok &= check("unchanged",read_record(after)&&!memcmp(before,after,RECORD)?"MATCH":"MISMATCH","MATCH");
    } else ok=0;
    close(fd);
    return ok?0:4;
}

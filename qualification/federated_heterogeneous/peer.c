/* Synthetic TCP effect witness, built into a disposable Linux system guest. */
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int allowed(const char *token, char role) {
    const char *phases[] = {"baseline", "partition", "recovery", "selective", "final"};
    char expect[64];
    for (size_t i = 0; i < sizeof(phases)/sizeof(phases[0]); ++i) {
        snprintf(expect,sizeof(expect),"%s-%c\n",phases[i],role);
        if (!strcmp(token,expect)) return 1;
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1],"a") && strcmp(argv[1],"b"))) return 2;
    char role = argv[1][0];
    struct sockaddr_in local = {0}, remote = {0};
    local.sin_family = AF_INET;
    local.sin_port = htons(29491);
    inet_pton(AF_INET,role=='a'?"192.0.2.1":"192.0.2.2",&local.sin_addr);
    int s = socket(AF_INET,SOCK_STREAM,0), one = 1;
    if (s < 0 || setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)) ||
        bind(s,(struct sockaddr *)&local,sizeof(local)) || listen(s,4)) {
        perror("peer setup"); return 3;
    }
    printf("PEER_READY role=%c\n",role); fflush(stdout);
    for (;;) {
        socklen_t len = sizeof(remote);
        int c = accept(s,(struct sockaddr *)&remote,&len);
        if (c < 0) { if (errno == EINTR) continue; perror("accept"); return 4; }
        struct timeval tv = {.tv_sec=3,.tv_usec=0};
        setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
        setsockopt(c,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
        char token[64] = {0}, reply[96] = {0};
        size_t used=0;
        while (used < sizeof(token)-1) {
            ssize_t n=recv(c,token+used,sizeof(token)-1-used,0);
            if (n <= 0) break;
            used += (size_t)n;
            if (token[used-1]=='\n') break;
        }
        if (remote.sin_addr.s_addr == inet_addr("192.0.2.3") && allowed(token,role)) {
            printf("PEER_EFFECT role=%c token=%s",role,token); fflush(stdout);
            int n=snprintf(reply,sizeof(reply),"echo:%c:%s",role,token);
            size_t sent=0;
            while (sent < (size_t)n) {
                ssize_t k=send(c,reply+sent,(size_t)n-sent,MSG_NOSIGNAL);
                if (k <= 0) break;
                sent+=(size_t)k;
            }
        }
        shutdown(c,SHUT_WR);
        close(c);
    }
}

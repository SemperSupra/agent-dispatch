/* SPDX-License-Identifier: Apache-2.0 */
/* Independent offline field projection. Never produces a wire response.
 * Values 2 and 3 are fixture capability parameters, not hardware identity.
 * Region and count are synthetic test inputs, not RF configuration.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

struct projection {
    uint16_t host_if, antenna_count, multicast_count, region, low_byte_projection;
};
static int field_preview(const uint8_t *q,size_t n,uint16_t region,uint16_t multicast,
                         struct projection *out) {
    if(!q||!out||n!=120||q[0]!=3||q[1]||q[2]!=120||q[3])return -1;
    for(size_t i=6;i<14;i++)if(q[i])return -1;
    for(size_t i=14;i<20;i++)if(q[i]!=255)return -1;
    for(size_t i=20;i<40;i++)if(q[i])return -1;
    for(size_t i=44;i<120;i++)if(q[i])return -1;
    /* Distinct analysis object; no OEM version, identity or queue address. */
    struct projection p={2,3,multicast,region,(uint16_t)(q[40]|1u)};
    *out=p;
    return 0;
}
static void request(uint8_t *q,uint32_t cookie) {
    memset(q,0,120);q[0]=3;q[2]=120;memset(q+14,255,6);
    for(unsigned i=0;i<4;i++)q[40+i]=(uint8_t)(cookie>>(8*i));
}
static int equal(const struct projection *a,const struct projection *b) {
    return a->host_if==b->host_if&&a->antenna_count==b->antenna_count&&
        a->multicast_count==b->multicast_count&&a->region==b->region&&
        a->low_byte_projection==b->low_byte_projection;
}
int main(void) {
    static const uint32_t cases[][3]={{0,0,0},{16,32,1},{4660,21930,160},{65535,65535,0xffffffffu}};
    uint8_t q[120],before[120];
    unsigned positive=0,negative=0;
    for(unsigned i=0;i<4;i++){
        request(q,cases[i][2]);memcpy(before,q,120);
        struct projection a,b;
        memset(&a,0xa5,sizeof(a));memset(&b,0x5a,sizeof(b));
        assert(field_preview(q,120,(uint16_t)cases[i][0],(uint16_t)cases[i][1],&a)==0);
        assert(field_preview(q,120,(uint16_t)cases[i][0],(uint16_t)cases[i][1],&b)==0);
        assert(equal(&a,&b)&&memcmp(before,q,120)==0);
        printf("OBS %u %u %u %u %u %u\n",i,a.host_if,a.antenna_count,a.multicast_count,a.region,a.low_byte_projection);
        positive++;
    }
    const unsigned offsets[]={0,1,2,6,14,24,44,119};
    for(unsigned i=0;i<8;i++){
        request(q,0);q[offsets[i]]^=1;
        struct projection out,saved;
        memset(&out,0x5a,sizeof(out));memcpy(&saved,&out,sizeof(out));
        memcpy(before,q,120);
        assert(field_preview(q,120,0,0,&out)==-1 && memcmp(&out,&saved,sizeof(out))==0 && memcmp(before,q,120)==0);
        negative++;
    }
    request(q,0);
    struct projection out,saved;
    memset(&out,0x5a,sizeof(out));memcpy(&saved,&out,sizeof(out));
    assert(field_preview(q,119,0,0,&out)==-1 && memcmp(&out,&saved,sizeof(out))==0);
    negative++;
    assert(field_preview(NULL,120,0,0,&out)==-1 && memcmp(&out,&saved,sizeof(out))==0);
    negative++;
    assert(field_preview(q,120,0,0,NULL)==-1);
    negative++;
    printf("PASS %u %u\n",positive,negative);
    return 0;
}

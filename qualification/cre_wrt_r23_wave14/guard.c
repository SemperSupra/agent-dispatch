/* SPDX-License-Identifier: Apache-2.0 */
/* Offline analysis-only projection; no device access or wire output. */
#include <stdint.h>
#include <stddef.h>
struct projection { uint16_t host_if, antenna_count, multicast_count, region, low_byte_projection; };
static int field_preview(const uint8_t *q,size_t n,uint16_t region,uint16_t multicast,struct projection *out) {
    if(!q||!out||n!=120)return -1;
    /* Flat-address targets only; subtract ordered addresses to avoid wrap. */
    const uintptr_t qa=(uintptr_t)(const void *)q, oa=(uintptr_t)(void *)out;
    if(oa>=qa ? oa-qa<n : qa-oa<sizeof(*out))return -1;
    if(q[0]!=3||q[1]||q[2]!=120||q[3])return -1;
    for(size_t i=6;i<14;i++)if(q[i])return -1;
    for(size_t i=14;i<20;i++)if(q[i]!=255)return -1;
    for(size_t i=20;i<40;i++)if(q[i])return -1;
    for(size_t i=44;i<120;i++)if(q[i])return -1;
    struct projection p={2,3,multicast,region,(uint16_t)(q[40]|1u)};
    *out=p;
    return 0;
}
static void fill(uint8_t *p,size_t n,uint8_t v){ for(size_t i=0;i<n;i++)p[i]=v; }
static void copy(uint8_t *a,const uint8_t *b,size_t n){for(size_t i=0;i<n;i++)a[i]=b[i];}
static int same(const uint8_t *a,const uint8_t *b,size_t n){for(size_t i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
static void request(uint8_t *q,uint32_t cookie){fill(q,120,0);q[0]=3;q[2]=120;fill(q+14,6,255);for(unsigned i=0;i<4;i++)q[40+i]=(uint8_t)(cookie>>(8*i));}
static int equal(const struct projection *a,const struct projection *b){return a->host_if==b->host_if&&a->antenna_count==b->antenna_count&&a->multicast_count==b->multicast_count&&a->region==b->region&&a->low_byte_projection==b->low_byte_projection;}
/* Distinct named failures, no assert/NDEBUG dependence. */
#define CHECK(x,c) do { if(!(x))return (c); } while(0)
static int suite(void){
    static const uint32_t cases[][3]={{0,0,0},{16,32,1},{4660,21930,160},{65535,65535,0xffffffffu}};
    uint8_t q[120],before[120];struct projection out,saved,base;
    for(unsigned i=0;i<4;i++){
        request(q,cases[i][2]);copy(before,q,120);
        struct projection want={2,3,(uint16_t)cases[i][1],(uint16_t)cases[i][0],(uint16_t)((cases[i][2]&255u)|1u)};
        for(unsigned j=0;j<2;j++){
            fill((uint8_t*)&out,sizeof out,j?0xa5:0x5a);
            CHECK(field_preview(q,120,(uint16_t)cases[i][0],(uint16_t)cases[i][1],&out)==0,1);
            CHECK(equal(&out,&want)&&same(q,before,120),2);
        }
    }
    request(q,0);CHECK(field_preview(q,120,0,0,&base)==0,3);
    unsigned denied=0,accepted=0,changed=0,unchanged=0;
    for(unsigned offset=0;offset<120;offset++)for(unsigned bit=0;bit<8;bit++){
        request(q,0);q[offset]^=(uint8_t)(1u<<bit);copy(before,q,120);
        fill((uint8_t*)&out,sizeof out,0x5a);copy((uint8_t*)&saved,(uint8_t*)&out,sizeof out);
        int rc=field_preview(q,120,0,0,&out);
        CHECK(same(q,before,120),4);
        if((offset>=4&&offset<=5)||(offset>=40&&offset<=43)){
            CHECK(rc==0,5);accepted++;
            struct projection want=base;
            if(offset==40&&bit>0){want.low_byte_projection=(uint16_t)(1u|(1u<<bit));changed++;}else unchanged++;
            CHECK(equal(&out,&want),6);
        }else{CHECK(rc==-1&&same((uint8_t*)&out,(uint8_t*)&saved,sizeof out),7);denied++;}
    }
    CHECK(denied==912&&accepted==48&&changed==7&&unchanged==41,8);
    request(q,0);fill((uint8_t*)&out,sizeof out,0x5a);copy((uint8_t*)&saved,(uint8_t*)&out,sizeof out);copy(before,q,120);
    CHECK(field_preview(q,119,0,0,&out)==-1&&field_preview(q,121,0,0,&out)==-1&&field_preview(0,120,0,0,&out)==-1&&field_preview(q,120,0,0,0)==-1,9);
    CHECK(same(q,before,120)&&same((uint8_t*)&out,(uint8_t*)&saved,sizeof out),10);
    /* Real struct objects in an array; use their character representation for input. */
    struct projection arena[32];uint8_t snapshot[sizeof arena];uint8_t *bytes=(uint8_t*)arena;
    unsigned overlaps=0,disjoint=0;
    for(unsigned r=0;r<=sizeof arena-120;r++){
      for(unsigned j=0;j<32;j++){
        fill(bytes,sizeof arena,0x5a);request(bytes+r,0);copy(snapshot,bytes,sizeof arena);
        unsigned o=j*sizeof(struct projection);
        int hit=(o<r+120&&r<o+sizeof(struct projection));
        int rc=field_preview(bytes+r,120,0,0,&arena[j]);
        if(hit){CHECK(rc==-1&&same(bytes,snapshot,sizeof arena),11);overlaps++;}
        else{
          CHECK(rc==0&&equal(&arena[j],&base),12);
          CHECK(same(bytes,snapshot,o)&&same(bytes+o+sizeof(struct projection),snapshot+o+sizeof(struct projection),sizeof arena-o-sizeof(struct projection)),13);disjoint++;
        }
      }
    }
    CHECK(overlaps+disjoint==(sizeof arena-119)*32&&overlaps>0&&disjoint>0,14);
    return 0;
}
#ifdef ARM_LINUX
__attribute__((noreturn)) void _start(void){register long r0 __asm__("r0")=suite();register long r7 __asm__("r7")=1;__asm__ volatile("svc 0" : : "r"(r0),"r"(r7):"memory");__builtin_unreachable();}
#else
#include <stdio.h>
int main(void){int rc=suite();printf("guard suite rc=%d; paired=8 single_bit=960 invalid_args=4 placements=%zu\n",rc,(sizeof(struct projection)*32-119)*32);return rc;}
#endif

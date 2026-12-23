/* SPDX-License-Identifier: GPL-2.0-or-later
 * Synthetic primitive qualification; no vendor hardware fidelity.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks;
#define CHECK(p) do { ++checks; if (!(p)) { fprintf(stderr,"failure line %d case %u\n",__LINE__,checks); exit(2); } } while (0)
#if PROFILE == 1
#include "asc_control.h"
/* The masked pending level is a proposed synthetic observation, not an IRQ wire. */
static bool level(const CreAscControl *s) { return s->enabled && s->tx_pending && s->tx_mask; }
static void run(void) {
 for (unsigned x=0;x<8;x++) {
  for (unsigned k=0;k<4;k++) for(unsigned w=1;w<=4;w++) for(unsigned v=0;v<=257;v++) {
   CreAscControl s={.enabled=(x&1)!=0,.tx_pending=(x&2)!=0,.tx_mask=(x&4)!=0};
   uint64_t offsets[]={0,0xf4,0xf8,0xfc};
   unsigned expected=x;
   bool ok=false;
   if(w==4) {
    if(k==0 && (v==0||v==256)){ok=true;expected=(x&6)|(v==256);}
    if(k==1 && v<=1){ok=true;expected=(x&3)|(v<<2);}
    if(k==2 && v==1){ok=true;expected=x&5;}
   }
   CHECK(cre_asc_control_write(&s,offsets[k],w,v)==ok);
   CHECK(((unsigned)s.enabled+2u*s.tx_pending+4u*s.tx_mask)==expected);
   CHECK(level(&s)==(expected==7));
   for(unsigned q=0;q<3;q++){uint64_t read=999; CHECK(cre_asc_control_read(&s,offsets[q],4,&read));CHECK(read==(q==0?(expected&1?256u:2u):q==1?!!(expected&4):!!(expected&2)));}
   cre_asc_control_reset(&s);CHECK(s.enabled&&!s.tx_mask&&!s.tx_pending&&!level(&s));
  }
 }
}
#elif PROFILE == 2
#include "onfi_discovery.h"
static void run(void) {
 CreOnfi s;cre_onfi_init(&s);uint8_t orig[256];memcpy(orig,s.page,256);
 uint16_t crc=0x4f4e; /* independent bitwise oracle: input bit folded directly */
 for(unsigned i=0;i<254;i++) for(unsigned b=0;b<8;b++) {
  unsigned feedback=!!(crc&0x8000)^!!(orig[i]&(128u>>b));
  crc=(uint16_t)(crc*2u);if(feedback) crc^=0x8005;
 }
 CHECK(crc==(orig[254]|(uint16_t)orig[255]<<8));
 for(unsigned cut=0;cut<=768;cut++){
  CHECK(cre_onfi_write(&s,0,1,0xec));CHECK(cre_onfi_write(&s,1,1,0));
  for(unsigned i=0;i<cut;i++){uint64_t v=999;CHECK(cre_onfi_read(&s,2,1,&v));CHECK(v==orig[i%256]);}
  CHECK(s.cursor==cut);
  uint64_t v=999;CHECK(!cre_onfi_read(&s,2,2,&v));CHECK(s.cursor==cut&&v==0);
  if(cut==768){CHECK(!cre_onfi_read(&s,2,1,&v));CHECK(v==0);CHECK(s.failed&&s.cursor==0);}
  CHECK(cre_onfi_write(&s,0,1,0xff));CHECK(s.cursor==0&&!s.failed);
  CHECK(!cre_onfi_read(&s,2,1,&v));CHECK(v==0);
  CHECK(cre_onfi_write(&s,0,1,0x90));CHECK(cre_onfi_write(&s,1,1,0x20));
  for(unsigned i=0;i<4;i++){CHECK(cre_onfi_read(&s,2,1,&v));CHECK(v==(unsigned char)"ONFI"[i]);}
  CHECK(!cre_onfi_read(&s,2,1,&v));CHECK(!memcmp(orig,s.page,256));
 }
}
#elif PROFILE == 3
#include "eip97_core.h"
/* Proposed generic descriptor-window guard, with no accelerator implementation. */
static bool window(uint64_t a,uint64_t l,uint64_t n){return l>0&&a<n&&l<=n-a;}
static bool disjoint(uint64_t a,uint64_t b,uint64_t len){return a<=b?len<=b-a:len<=a-b;}
static bool admissible(uint64_t a,uint64_t b,uint64_t l,uint64_t n){return window(a,l,n)&&window(b,l,n)&&disjoint(a,b,l);}
static void run(void){
 for(unsigned a=0;a<34;a++)for(unsigned b=0;b<34;b++)for(unsigned l=0;l<34;l++){
  bool expected=l!=0&&a+l<=32&&b+l<=32;
  if(expected) for(unsigned i=a;i<a+l;i++)for(unsigned j=b;j<b+l;j++)if(i==j)expected=false;
  CHECK(admissible(a,b,l,32)==expected);
 }
 CHECK(!admissible(UINT64_MAX,0,1,32));CHECK(!admissible(1,2,UINT64_MAX,32));CHECK(admissible(UINT64_MAX-2,0,1,UINT64_MAX));
 for(unsigned initial=0;initial<2;initial++)for(unsigned offset=0;offset<6;offset++)for(unsigned width=1;width<=4;width++)for(unsigned value=0;value<4;value++){
  uint64_t offsets[]={CRE_EIP97_CLOCK_ON,CRE_EIP97_CLOCK_OFF,CRE_EIP97_VERSION,CRE_EIP97_OPTIONS,CRE_EIP97_CLOCK_STATE,0};
  CreEIP97LabState s;cre_eip97_reset(&s);s.synthetic_clock=initial;
  bool expect=offset<2&&width==4&&value==1;CHECK(cre_eip97_write(&s,offsets[offset],width,value)==expect);
  CHECK(s.synthetic_clock==(expect?offset==0:initial!=0));CHECK(s.accepted_writes==(unsigned)expect);CHECK(s.denied_accesses==(unsigned)!expect);
  cre_eip97_reset(&s);CHECK(!s.synthetic_clock&&!s.denied_accesses&&!s.accepted_writes);
 }
}
#else
#error unknown profile
#endif
int main(void){run();printf("profile=%d checks=%u PASS_SCOPED_PORTABLE\n",PROFILE,checks);return 0;}

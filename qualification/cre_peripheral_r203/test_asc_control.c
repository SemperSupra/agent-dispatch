/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "asc_control.h"
#include <stdio.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed at %d\n", __LINE__); return 1; } } while (0)
int main(void) {
    CreAscControl s; uint64_t v=0;
    cre_asc_control_reset(&s);
    CHECK(cre_asc_control_read(&s,CRE_ASC_CLC,4,&v)&&v==0x100);
    CHECK(cre_asc_control_write(&s,CRE_ASC_CLC,4,0)&&!s.enabled);
    CHECK(cre_asc_control_read(&s,CRE_ASC_CLC,4,&v)&&v==2);
    CHECK(!cre_asc_control_write(&s,CRE_ASC_CLC,4,0x101)&&!s.enabled);
    CHECK(!cre_asc_control_write(&s,CRE_ASC_CLC,1,1)&&!s.enabled);
    CHECK(cre_asc_control_write(&s,CRE_ASC_CLC,4,0x100)&&s.enabled);
    CHECK(cre_asc_control_write(&s,CRE_ASC_IRNREN,4,1)&&s.tx_mask);
    s.tx_pending=true;
    CHECK(cre_asc_control_read(&s,CRE_ASC_IRNCR,4,&v)&&v==1);
    CHECK(!cre_asc_control_write(&s,CRE_ASC_IRNCR,4,2)&&s.tx_pending);
    CHECK(cre_asc_control_write(&s,CRE_ASC_IRNCR,4,1)&&!s.tx_pending);
    s.tx_pending=true; cre_asc_control_reset(&s);
    CHECK(s.enabled&&!s.tx_mask&&!s.tx_pending);
    puts("11 portable control checks passed"); return 0;
}

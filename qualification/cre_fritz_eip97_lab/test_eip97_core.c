/* Independently authored synthetic protocol and negative controls only. */
#include <assert.h>
#include <stdio.h>
#include "eip97_core.h"

int main(void)
{
    CreEIP97LabState s = {0};
    uint64_t v = UINT64_C(0xdeadbeef);
    cre_eip97_reset(&s);

    assert(cre_eip97_read(&s, CRE_EIP97_VERSION, 4, &v));
    assert(v == CRE_EIP97_SYNTH_VERSION);
    assert(cre_eip97_read(&s, CRE_EIP97_OPTIONS, 4, &v) && v == 0);
    assert(cre_eip97_read(&s, CRE_EIP97_CLOCK_STATE, 4, &v) && v == 0);

    assert(cre_eip97_write(&s, CRE_EIP97_CLOCK_ON, 4, 1));
    assert(cre_eip97_read(&s, CRE_EIP97_CLOCK_STATE, 4, &v) && v == 1);

    /* Same register address with unapproved value is a negative control. */
    assert(!cre_eip97_write(&s, CRE_EIP97_CLOCK_ON, 4, 0));
    assert(!cre_eip97_write(&s, CRE_EIP97_CLOCK_ON, 1, 1));
    assert(!cre_eip97_write(&s, CRE_EIP97_VERSION, 4, 1));
    assert(!cre_eip97_write(&s, UINT64_C(0x100), 4, 1));
    assert(!cre_eip97_read(&s, UINT64_C(0x100), 4, &v));
    assert(!cre_eip97_read(&s, CRE_EIP97_CLOCK_STATE, 1, &v));

    assert(cre_eip97_read(&s, CRE_EIP97_CLOCK_STATE, 4, &v) && v == 1);
    assert(s.denied_accesses == 6);
    assert(s.accepted_writes == 1);

    assert(cre_eip97_write(&s, CRE_EIP97_CLOCK_OFF, 4, 1));
    assert(cre_eip97_read(&s, CRE_EIP97_CLOCK_STATE, 4, &v) && v == 0);
    assert(s.accepted_writes == 2);

    cre_eip97_reset(&s);
    assert(s.denied_accesses == 0 && s.accepted_writes == 0);
    assert(cre_eip97_read(&s, CRE_EIP97_CLOCK_STATE, 4, &v) && v == 0);
    puts("CRE_EIP97_SYNTHETIC_CORE_PASS");
    return 0;
}

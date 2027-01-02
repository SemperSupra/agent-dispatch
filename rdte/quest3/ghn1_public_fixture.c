/* Synthetic, redistributable Ghidra source-known ELF fixture only.
 * Never a recovered Meta/Quest/Horizon binary or target trust root. */
#include <stdint.h>
#include <stdio.h>
__attribute__((noinline, used)) uint64_t cre_probe(uint64_t a) {
    volatile uint64_t b = a ^ UINT64_C(0x13572468);
    return (b << 1) | (b >> 63);
}
__attribute__((noinline, used)) uint64_t cre_transform(uint64_t a) {
    return cre_probe(a + 7) ^ UINT64_C(0x55AA55AA);
}
__attribute__((noinline, used)) int cre_entry(int a) {
    return (int)(cre_transform((uint64_t)(unsigned)a) & 0x7FFFFFFF);
}
int main(void) {
    unsigned answer = (unsigned)cre_entry(42);
    printf("CRE_GH_N1:%u\n", answer);
    return answer == 0 ? 1 : 0;
}

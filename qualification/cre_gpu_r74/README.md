# R74 synthetic CCSR channel state

R74 is a default-off diagnostic candidate composed after the exact R72 GPU source patch. The opt-in QOM property is `cre-r74-channel-state`. In that mode the five synthetic slots 0, 7, 127, 128, and 511 each accept a fixed coherent instance word `0xa0080020 + slot`. They recognize a single enable-set or enable-clear pulse and synthesize the readable enable bit. A command pulse never appears in readback. The model refuses dual pulses and treats the readable enable bit as an inert write echo. An exact zero instance word clears the synthetic binding and enable state. Reset clears all five synthetic slots. Other slots and opt-out mode fall through to the donor path.

The synthetic state does not update the donor register array that contains executable channel bindings. There is no RAMFC/PDB read, USERD invocation, context admission, scheduling, completion, new interrupt behavior, or physical GPU qualification. The five slots include register coverage beyond the donor's 128-entry USERD iteration. The fixed instance words and dual-pulse behavior are candidate choices. Migration is refused when opt-in state exists. [R73 raw-register baseline](https://github.com/SemperSupra/agent-dispatch/pull/1345) · [R74 scope](https://github.com/mark-e-deyoung/ghidra-tools/issues/27#issuecomment-7332082674)

Compile and run the pure C channel fixture with assertions enabled:

```sh
cc -std=c11 -Wall -Wextra -Werror fixture.c -o /tmp/cre-r74-fixture
/tmp/cre-r74-fixture
```

For native preparation, compose the merged R72 patch on the published donor first. Then run `python3 apply.py` against the disposable R72 `gpu.c` and record the emitted source digest. The installer refuses a different source digest or non-unique anchor. A successful source fixture does not establish native integration. [R72 source](https://github.com/SemperSupra/agent-dispatch/tree/acf101c86e430e4696c291a31a55e251c69b24e2/qualification/cre_gpu_r72)

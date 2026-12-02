# R75 synthetic context evidence checks

This offline check exercises the receipt distinctions in the [R75 readiness checkpoint](https://github.com/mark-e-deyoung/ghidra-tools/issues/27#issuecomment-7333357252). The native R74 diagnostic used draft #1346 head `722f4b11505a2fa2b96590dd87e491f0352237fb`. R75 native qualification belongs to the source-owning lane.

Run `python -B -m unittest discover -s qualification/cre_gpu_r75 -v` from the repository root.

The checker compares a receipt with one independently supplied run, operation, channel, binding generation, region and exact byte span. Both snapshots and the terminal classification must carry that binding before they can qualify an observation. Equal bytes from a different operation are insufficient. The fixed span and alignment are synthetic fixture values. Input bytes encode an abstract JSON object with separately named guest-physical PDB and GPU-virtual GPFIFO values. The test only decodes those values. It includes no hardware register layout, pointer traversal or DMA implementation.

Two distinct fresh inputs must match their independently staged bytes and typed values. Each snapshot supplies two four-byte guards and three unsigned 32-bit status words for this fixture. The negative cases distinguish refusal before issuing a read, an issued transaction that failed, and a completed read whose shape was refused. Missing or contradictory identity, byte count, content, or terminal evidence yields `UNKNOWN`. Independently observed changes to descriptor bytes, guards, status or sampled IRQ level remain `UNEXPECTED_EFFECT` even when terminal evidence is missing. Both IRQ level samples must be low for qualification. The samples provide no evidence about intervening IRQ edges.

The test inputs supply before/after snapshots and the terminal-order verdict. This fixture does not establish their provenance, capture completeness, a native no-read claim or admission for any real context.

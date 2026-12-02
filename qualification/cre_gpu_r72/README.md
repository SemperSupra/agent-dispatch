# R72 bounded runlist-memory observation

Experimental, not selected for production. It composes the accepted R70 source and keeps all nonempty requests blocked without a completion interrupt. The R72 read path is disabled unless R70 is explicitly enabled and a lab operator selects one aligned guest-physical DRAM page. Example in the disposable 1-GiB Tegra X1 diagnostic environment:

```
-global driver=tegra.gpu,property=cre-r70-empty-runlist,value=on
-global driver=tegra.gpu,property=cre-r72-runlist-page,value=2147549184
```

The two arguments together admit only engine 0, coherent system aperture, exact page match and 1–16 eight-byte entries (at most 128 bytes), provided the actual mapped section is ordinary named Tegra DRAM and the device callback holds BQL. No reads on pre-admission refusal; no writes to descriptor memory; no completion even for valid descriptor shape. The existing R70 blocked state prevents a second fetch until reset. Empty commands and default-off operation preserve R70 behavior.

The native adapter calls QEMU's memory-only DMA API in the system address space. This is not GPU IOMMU translation, DMA isolation for a full live system, channel-context admission, TSG scheduling, migration or physical-fidelity qualification. Diagnostic logs report bounded reason codes, length, shape and an FNV-1a fingerprint of the admitted synthetic buffer, not raw words. The fingerprint is not cryptographic or a confidentiality guarantee; admit only synthetic laboratory data. The test independently stages and reads the descriptor bytes and predicts the fingerprint. The public runner builds the exact pinned donor and composed candidate, runs native paused tests and repeats the earlier R70 regression. Fixture and native results have separate acceptance.

Authority and continuation: CRE GPU DLE #27. No new control plane or production selection.
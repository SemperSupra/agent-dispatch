# Maxwell IADD qualification

Run `python3 check_encodings.py`, `go test -race -count=1 ./...` and `go vet ./...` on Linux. The encoding check uses Python 3.12+, curl, GCC and Perl. It verifies pinned public donor source hashes, assembles six original cases with MaxAs and independently checks the decoded operands with envytools.

The Go fixture admits one plain register IADD in one lane. It checks wraparound and refusal without register effects. GPU hardware, guest driver submission and virtual-device execution are outside this qualification.

The integrated memory fixture admits a PCAS signaling pair, validates a synthetic QMD 1.7 descriptor, fetches one IADD, and copies the destination register to a dedicated output word. This copy is fixture-owned. It exercises neither a Maxwell store instruction nor QEMU DMA. Two input values verify that the result depends on the fetched operands. Refusal checks compare the complete memory image.

# Maxwell IADD qualification

Run `python3 check_encodings.py`, `go test -race -count=1 ./...` and `go vet ./...` on Linux. The encoding check uses Python 3.12+, curl, GCC and Perl. It verifies pinned public donor source hashes, assembles six original cases with MaxAs and independently checks the decoded operands with envytools.

The Go fixture admits one plain register IADD in one lane. It checks wraparound and refusal without register effects. GPU hardware, guest driver submission and virtual-device execution are outside this qualification.

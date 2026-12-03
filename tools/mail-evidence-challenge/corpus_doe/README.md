# Public synthetic corpus donor screening — bounded paired DOE
The checked-in `fixtures.json` contains three unchanged public, fictional EML source
blobs from [OrgSmith](https://github.com/peterzat/OrgSmith/tree/744091396941fa1593af6b0b86b747786896fd42).
Its Apache-2.0 LICENSE and upstream NOTICE are retained beside the sample.
All addresses are fictional according to the upstream NOTICE; never contact them.
The exact upstream Git blob SHA-1 is checked as an identity witness, not a cryptographic security guarantee.

Three source families, six manually selected literal body queries, two representation
arms (encoded RFC822 body versus quoted-printable-decoded body), three seeded input-order
permutations. Scope filtering before search; verify exact byte offsets in the selected
representation, source blob identity, forbidden-tenant and no-answer controls.
Expected paired result: encoded 3/6, decoded 6/6 in each permutation.
Original UTF-8 EN/DE/TH roundtrip controls test a different input, not donor multilingual coverage.
The same small corpus is intentionally reused across seeds; they measure order stability,
not independent populations or model seeds. No retrieval ranking or inference claim, no
native PST, no private data, no model, no network fetch at runtime and no workflow changes.
This is one initial corpus ingestion/provenance screening arm, not a ranking of corpus donors.

Run `go test -count=2 -v ./corpus_doe` in the existing Go module. Existing public
CPU qualification already invokes `go test -count=2 ./...` on this package.

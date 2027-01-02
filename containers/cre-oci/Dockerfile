# Source-neutral public OCI workcells. No proprietary firmware or private CRE code.
# Both produced images are shell-less scratch images with a numeric non-root UID.
FROM golang:1.24-bookworm AS core-builder
WORKDIR /src
COPY containers/cre-oci/core/ ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" \
    -o /out/cre-oci .

FROM scratch AS core
LABEL org.opencontainers.image.title="CRE stateless core (synthetic preview)" \
      org.opencontainers.image.description="Read-only source identity CLI; no live CRE target attachment" \
      org.opencontainers.image.source="https://github.com/SemperSupra/agent-dispatch" \
      org.opencontainers.image.licenses="MIT"
COPY --from=core-builder /out/cre-oci /usr/local/bin/cre-oci
COPY containers/cre-oci/LICENSE-MIT /licenses/cre-oci-mit.txt
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cre-oci"]
CMD ["describe"]

FROM scratch AS qemu-user
LABEL org.opencontainers.image.title="CRE QEMU MIPS userspace workcell (synthetic preview)" \
      org.opencontainers.image.description="Static public MIPS32r2 Linux ELF through pinned-image QEMU-user; no real firmware/board" \
      org.opencontainers.image.source="https://github.com/SemperSupra/agent-dispatch" \
      org.opencontainers.image.licenses="GPL-2.0-or-later AND MIT"
COPY containers/cre-oci/.dist/qemu-mips-static /usr/bin/qemu-mips-static
COPY containers/cre-oci/.dist/fixture-mips-o32 /opt/cre/fixture-mips-o32
COPY containers/cre-oci/.dist/build-identities.txt /opt/cre/build-identities.txt
COPY containers/cre-oci/.dist/qemu-user-static.copyright /licenses/qemu-user-static.copyright
COPY --from=core-builder /out/cre-oci /usr/local/bin/cre-oci
COPY containers/cre-oci/LICENSE-MIT /licenses/cre-oci-mit.txt
USER 65532:65532
ENTRYPOINT ["/usr/bin/qemu-mips-static"]
CMD ["-cpu", "24KEc", "/opt/cre/fixture-mips-o32"]

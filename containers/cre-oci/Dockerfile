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

FROM ubuntu:24.04 AS qemu-builder
ENV DEBIAN_FRONTEND=noninteractive
# Ubuntu's default container APT URLs use HTTP port 80; the public runner
# egress path refuses that transport. Use authenticated HTTPS with a deadline.
RUN sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources && \
    apt-get -o Acquire::Retries=0 -o Acquire::https::Timeout=25 update -qq && \
    apt-get -o Acquire::Retries=0 -o Acquire::https::Timeout=25 \
      install -y --no-install-recommends \
      qemu-user-static binutils-mips-linux-gnu && \
    rm -rf /var/lib/apt/lists/*
COPY containers/cre-oci/fixtures/mips-o32-r2.S /src/fixture.S
RUN mkdir -p /out && \
    mips-linux-gnu-as -32 -mips32r2 -o /out/fixture.o /src/fixture.S && \
    mips-linux-gnu-ld -m elf32btsmip -static -e _start \
      -o /out/fixture-mips-o32 /out/fixture.o && \
    mips-linux-gnu-readelf -h /out/fixture-mips-o32 | grep -q 'MIPS' && \
    timeout --signal=TERM --kill-after=3s 25s \
      /usr/bin/qemu-mips-static -cpu 24KEc /out/fixture-mips-o32 | \
      grep -Fxq 'CRE_QEMU_MIPS_O32_OK' && \
    (sha256sum /usr/bin/qemu-mips-static /out/fixture-mips-o32; \
     dpkg-query -W -f='${Package} ${Version}\n' qemu-user-static binutils-mips-linux-gnu) \
      > /out/build-identities.txt

FROM scratch AS qemu-user
LABEL org.opencontainers.image.title="CRE QEMU MIPS userspace workcell (synthetic preview)" \
      org.opencontainers.image.description="Static public MIPS32r2 Linux ELF through pinned-image QEMU-user; no real firmware/board" \
      org.opencontainers.image.source="https://github.com/SemperSupra/agent-dispatch" \
      org.opencontainers.image.licenses="GPL-2.0-or-later AND MIT"
COPY --from=qemu-builder /usr/bin/qemu-mips-static /usr/bin/qemu-mips-static
COPY --from=qemu-builder /out/fixture-mips-o32 /opt/cre/fixture-mips-o32
COPY --from=qemu-builder /out/build-identities.txt /opt/cre/build-identities.txt
COPY --from=qemu-builder /usr/share/doc/qemu-user-static/copyright /licenses/qemu-user-static.copyright
COPY --from=core-builder /out/cre-oci /usr/local/bin/cre-oci
COPY containers/cre-oci/LICENSE-MIT /licenses/cre-oci-mit.txt
USER 65532:65532
ENTRYPOINT ["/usr/bin/qemu-mips-static"]
CMD ["-cpu", "24KEc", "/opt/cre/fixture-mips-o32"]

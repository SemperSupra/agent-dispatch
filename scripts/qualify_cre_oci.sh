#!/usr/bin/env bash
# Public-safe source-known OCI/QEMU proof. Never contacts a router.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${RUNNER_TEMP:?required ephemeral runner}"
work="${RUNNER_TEMP}/cre-oci"
mkdir -p "$work"
cleanup_owned() {
  while IFS= read -r container_id; do
    if [[ -n "$container_id" ]]; then timeout --signal=TERM --kill-after=2s 20s docker rm -f "$container_id" >/dev/null 2>&1 || true; fi
  done < <(docker ps -aq --filter label=cre.oci.workcell=r0 2>/dev/null || true)
}
trap cleanup_owned EXIT

test "$(git status --porcelain | wc -l)" -eq 0
source_sha="$(git rev-parse HEAD)"
test "${#source_sha}" -eq 40

# Use the hosted runner's signed, configured Ubuntu mirror. In-image APT
# over external HTTP/HTTPS was blocked by the runner network/certificate setup.
# Stage only exact open-source QEMU and source-constructed MIPS test bytes.
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends qemu-user-static binutils-mips-linux-gnu
install -d containers/cre-oci/.dist
mips-linux-gnu-as -32 -mips32r2 -o "$work/fixture.o" containers/cre-oci/fixtures/mips-o32-r2.S
mips-linux-gnu-ld -m elf32btsmip -static -e _start -o "$work/fixture-mips-o32" "$work/fixture.o"
mips-linux-gnu-readelf -h "$work/fixture-mips-o32" | grep -q MIPS
timeout --signal=TERM --kill-after=5s 25s /usr/bin/qemu-mips-static -cpu 24KEc "$work/fixture-mips-o32" | grep -Fxq 'CRE_QEMU_MIPS_O32_OK'
cp /usr/bin/qemu-mips-static containers/cre-oci/.dist/qemu-mips-static
cp "$work/fixture-mips-o32" containers/cre-oci/.dist/fixture-mips-o32
cp /usr/share/doc/qemu-user-static/copyright containers/cre-oci/.dist/qemu-user-static.copyright
sha256sum containers/cre-oci/.dist/qemu-mips-static containers/cre-oci/.dist/fixture-mips-o32 > containers/cre-oci/.dist/build-identities.txt
dpkg-query -W -f='${Package} ${Version}\n' qemu-user-static binutils-mips-linux-gnu >> containers/cre-oci/.dist/build-identities.txt

# This image family has no private source, proprietary guest material, or runtime secrets.
timeout --signal=TERM --kill-after=10s 600s docker build --progress=plain -f containers/cre-oci/Dockerfile \
  --target core -t cre-oci-core-r0:preview .
timeout --signal=TERM --kill-after=10s 600s docker build --progress=plain -f containers/cre-oci/Dockerfile \
  --target qemu-user -t cre-qemu-user-r0:preview .

safe_args=(
  --rm --network none --read-only --cap-drop ALL
  --security-opt no-new-privileges --user 65532:65532
  --pids-limit 64 --memory 256m --cpus 1
  --tmpfs /tmp:rw,nosuid,nodev,size=16m
)
timeout --signal=TERM --kill-after=5s 45s docker run "${safe_args[@]}" --label cre.oci.workcell=r0 cre-oci-core-r0:preview describe > "$work/core.json"
timeout --signal=TERM --kill-after=5s 45s docker run "${safe_args[@]}" --label cre.oci.workcell=r0 \
  cre-qemu-user-r0:preview -cpu 24KEc /opt/cre/fixture-mips-o32 \
  > "$work/guest.stdout"
timeout --signal=TERM --kill-after=5s 45s docker run "${safe_args[@]}" --label cre.oci.workcell=r0 --entrypoint /usr/local/bin/cre-oci \
  cre-qemu-user-r0:preview sha256 /opt/cre/fixture-mips-o32 \
  > "$work/guest-identity.json"

# Deliberate refusal/negative control. Do not upload unrestricted QEMU stderr.
set +e
timeout --signal=TERM --kill-after=5s 45s docker run "${safe_args[@]}" --label cre.oci.workcell=r0 \
  cre-qemu-user-r0:preview -cpu definitely-not-a-real-cpu /opt/cre/fixture-mips-o32 \
  > "$work/bad.stdout" 2> "$work/bad.stderr"
bad_rc="$?"
timeout --signal=TERM --kill-after=3s 14s docker run "${safe_args[@]}" --label cre.oci.workcell=r0 \
  cre-qemu-user-r0:preview -cpu 4Kc /opt/cre/fixture-mips-o32 \
  > "$work/older.stdout" 2> "$work/older.stderr"
older_rc="$?"
set -e
test "$bad_rc" -ne 0
printf '%s\n' "$bad_rc" > "$work/bad-rc.txt"
printf '%s\n' "$older_rc" > "$work/older-rc.txt"

# A timeout can terminate only the Docker CLI, leaving the exact owned
# container alive. Retire that container through the provider and verify
# absence before image export/removal; never signal foreign containers.
cleanup_owned
remaining="$(docker ps -aq --filter label=cre.oci.workcell=r0)"
if [[ -n "$remaining" ]]; then
  echo "CRE_OCI_OWNED_RETIREMENT_NOT_CONFIRMED" >&2
  exit 1
fi
printf '1\n' > "$work/owned-retirement-confirmed.txt"

# Images are loadable archives for external evaluation even if GHCR publishing is refused.
docker image inspect cre-oci-core-r0:preview cre-qemu-user-r0:preview > "$work/images.json"
docker save -o "$work/cre-oci-core-r0.tar" cre-oci-core-r0:preview
docker save -o "$work/cre-qemu-user-r0.tar" cre-qemu-user-r0:preview
gzip -n -1 "$work/cre-oci-core-r0.tar"
gzip -n -1 "$work/cre-qemu-user-r0.tar"
test -s "$work/cre-oci-core-r0.tar.gz"
test -s "$work/cre-qemu-user-r0.tar.gz"

# Actual round-trip from the exported files, not only an in-memory build.
docker image rm cre-oci-core-r0:preview cre-qemu-user-r0:preview
docker load -i "$work/cre-oci-core-r0.tar.gz" > /dev/null
docker load -i "$work/cre-qemu-user-r0.tar.gz" > /dev/null
timeout --signal=TERM --kill-after=5s 45s docker run "${safe_args[@]}" --label cre.oci.workcell=r0 cre-oci-core-r0:preview describe > "$work/replayed-core.json"
timeout --signal=TERM --kill-after=5s 45s docker run "${safe_args[@]}" --label cre.oci.workcell=r0 \
  cre-qemu-user-r0:preview -cpu 24KEc /opt/cre/fixture-mips-o32 \
  > "$work/replayed-guest.stdout"

python3 scripts/verify_cre_oci.py make "$work" "$source_sha" "${GITHUB_RUN_ID:-local}"
python3 scripts/verify_cre_oci.py verify "$work/receipt.json"
sha256sum "$work/"*.tar.gz
echo "CRE_OCI_REAL_CONTAINER_AND_MIPS_PASS"

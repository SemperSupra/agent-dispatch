#!/usr/bin/env bash
# Public-safe exact-GHCR finite-body Docker observation.
set -euo pipefail
: "${RUNNER_TEMP:?ephemeral runner required}"
: "${GITHUB_SHA:?source identity required}"
: "${GITHUB_RUN_ID:?run identity required}"
IMAGE="ghcr.io/sempersupra/cre-oci-core@sha256:6a8d17a3690c00e36507cdd257d474de5ab6c0b8d566c02780a6e13516689c0d"
QEMU_IMAGE="ghcr.io/sempersupra/cre-qemu-user@sha256:f5031870779da08d88b50fa2e7c42719e325825e846bf5ce28bbf8f3742731a0"
work="${RUNNER_TEMP}/cre-ghcr-body"
mkdir -p "$work"
owner="cre-oci-body-${GITHUB_RUN_ID}"
owned=""
foreign=""
qemu_id=""
cleanup() {
  if [[ -n "$owned" ]]; then docker rm -f "$owned" >/dev/null 2>&1 || true; fi
  if [[ -n "$foreign" ]]; then docker rm -f "$foreign" >/dev/null 2>&1 || true; fi
  if [[ -n "$qemu_id" ]]; then docker rm -f "$qemu_id" >/dev/null 2>&1 || true; fi
  docker logout ghcr.io >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker logout ghcr.io >/dev/null 2>&1 || true
pull_class="ANONYMOUS_UNAVAILABLE_OR_DENIED"
if timeout 90s docker pull "$IMAGE" >"$work/anonymous.stdout" 2>"$work/anonymous.stderr"; then
  pull_class="ANONYMOUS_PULL_PASS"
else
  : "${GH_TOKEN:?token required for bounded retry}"
  printf '%s' "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin >/dev/null
  timeout 90s docker pull "$IMAGE" >"$work/auth.stdout" 2>"$work/auth.stderr"
  pull_class="AUTHENTICATED_PULL_PASS_AFTER_ANONYMOUS_UNAVAILABLE"
fi
docker image inspect "$IMAGE" > "$work/image.json"

common=(--network none --read-only --cap-drop ALL
  --security-opt no-new-privileges --user 65532:65532
  --pids-limit 64 --memory 128m)
owned="$(docker create "${common[@]}" \
   --label "cre.oci.owner=$owner" "$IMAGE" describe)"
foreign="$(docker create "${common[@]}" \
   --label "cre.oci.owner=foreign-$owner" "$IMAGE" describe)"
if [[ "$owned" == "$foreign" || ! "$owned" =~ ^[a-f0-9]{64}$ || ! "$foreign" =~ ^[a-f0-9]{64}$ ]]; then
  echo "CRE_BODY_BAD_IDENTITY" >&2; exit 2
fi
timeout 30s docker start -a "$owned" > "$work/body.json"
docker inspect "$owned" > "$work/owned-after.json"
docker inspect "$foreign" > "$work/foreign-before.json"
retire_if_owned() {
  local id="$1"
  local label
  label="$(docker inspect --format '{{index .Config.Labels "cre.oci.owner"}}' "$id")" || return 12
  if [[ "$label" != "$owner" ]]; then return 13; fi
  timeout 20s docker rm "$id" >/dev/null
}
set +e
retire_if_owned "$foreign"
refusal_rc="$?"
set -e
if [[ "$refusal_rc" -ne 13 ]]; then
  echo "CRE_BODY_FOREIGN_RETIREMENT_NOT_REFUSED" >&2; exit 2
fi
retire_if_owned "$owned"
remaining="$(docker ps -aq --no-trunc --filter "label=cre.oci.owner=$owner")"
if [[ -n "$remaining" ]]; then
  echo "CRE_BODY_OWNED_INVENTORY_NOT_EMPTY" >&2; exit 2
fi
docker inspect "$foreign" > "$work/foreign-after.json"
# Independently test the other released public preview image in the *fresh*
# consumer runner. This exercises real MIPS instructions, not only a tag pull.
docker logout ghcr.io >/dev/null 2>&1 || true
qemu_pull_class="ANONYMOUS_UNAVAILABLE_OR_DENIED"
if timeout 90s docker pull "$QEMU_IMAGE" > "$work/qemu-pull.stdout" 2> "$work/qemu-pull.stderr"; then
  qemu_pull_class="ANONYMOUS_PULL_PASS"
else
  : "${GH_TOKEN:?bounded fallback needs token}"
  printf '%s' "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin >/dev/null
  timeout 90s docker pull "$QEMU_IMAGE" > "$work/qemu-auth.stdout" 2> "$work/qemu-auth.stderr"
  qemu_pull_class="AUTHENTICATED_PULL_PASS_AFTER_ANONYMOUS_UNAVAILABLE"
fi
docker image inspect "$QEMU_IMAGE" > "$work/qemu-image.json"
qemu_id="$(docker create --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 65532:65532 --pids-limit 64 \
  --memory 256m --label "cre.oci.owner=$owner" "$QEMU_IMAGE" \
  -cpu 24KEc /opt/cre/fixture-mips-o32)"
if [[ ! "$qemu_id" =~ ^[a-f0-9]{64}$ ]]; then
  echo "CRE_QEMU_BAD_CONTAINER_IDENTITY" >&2; exit 2
fi
timeout 30s docker start -a "$qemu_id" > "$work/qemu-body.stdout"
docker inspect "$qemu_id" > "$work/qemu-after.json"
docker rm "$qemu_id" >/dev/null
remaining="$(docker ps -aq --no-trunc --filter "label=cre.oci.owner=$owner")"
if [[ -n "$remaining" ]]; then
  echo "CRE_QEMU_OWNED_BODY_NOT_RETIRED" >&2; exit 2
fi

python3 scripts/verify_cre_ghcr_body.py make "$work" "$GITHUB_SHA" "$GITHUB_RUN_ID" "$pull_class" "$refusal_rc" "$qemu_pull_class"
python3 scripts/verify_cre_ghcr_body.py verify "$work/receipt.json"
echo "CRE_GHCR_EXTERNAL_BODY_LIFECYCLE_PASS"

#!/usr/bin/env bash
# Keep trying to create an Always Free Oracle Cloud VM for burrow until there is capacity.
#
# Needs the OCI CLI (`brew install oci-cli`) configured in ~/.oci/config.
# Alternates between VM.Standard.A1.Flex (ARM) and VM.Standard.E2.1.Micro (AMD).
#
# Env overrides:
#   SSH_PUB_KEY  public key for the ubuntu user   (default ~/.ssh/oracle_burrow.pub)
#   SUBNET_ID    subnet to use                    (default: first public subnet found)
#   SHAPES       shapes to try, space separated   (default "VM.Standard.A1.Flex VM.Standard.E2.1.Micro")
#   INTERVAL     seconds between attempts         (default 60)
#   NAME         instance display name            (default burrow)

set -uo pipefail

SSH_PUB_KEY="${SSH_PUB_KEY:-$HOME/.ssh/oracle_burrow.pub}"
SHAPES="${SHAPES:-VM.Standard.A1.Flex VM.Standard.E2.1.Micro}"
INTERVAL="${INTERVAL:-60}"
NAME="${NAME:-burrow}"
OCI_CONFIG="${OCI_CLI_CONFIG_FILE:-$HOME/.oci/config}"

log() { echo "$(date '+%H:%M:%S')  $*"; }
die() { echo "error: $*" >&2; exit 1; }

# Run an oci command, retrying while a new API key is still propagating (401) or we are rate limited.
ERR_FILE="$(mktemp)"
trap 'rm -f "$ERR_FILE"' EXIT
oci_call() {
  local out i
  for i in 1 2 3 4 5 6 7 8 9 10; do
    if out="$(oci "$@" 2>"$ERR_FILE")"; then printf '%s' "$out"; return 0; fi
    grep -qiE 'NotAuthenticated|TooManyRequests|"status": (401|429)' "$ERR_FILE" || break
    sleep 15
  done
  cat "$ERR_FILE" >&2
  return 1
}

command -v oci >/dev/null || die "OCI CLI not found. Install it with: brew install oci-cli"
[ -f "$OCI_CONFIG" ] || die "$OCI_CONFIG not found. See the setup steps for creating an API key."
[ -f "$SSH_PUB_KEY" ] || die "SSH public key $SSH_PUB_KEY not found"

# Always Free resources live in the root compartment, whose OCID is the tenancy OCID.
COMPARTMENT="$(sed -n 's/^tenancy *= *//p' "$OCI_CONFIG" | head -1)"
[ -n "$COMPARTMENT" ] || die "no tenancy= line in $OCI_CONFIG"

log "Checking for an existing '$NAME' instance..."
EXISTING="$(oci_call compute instance list --compartment-id "$COMPARTMENT" --display-name "$NAME" --all \
  --query 'data[?"lifecycle-state"!=`TERMINATED` && "lifecycle-state"!=`TERMINATING`] | [0].id' \
  --raw-output)" || die "could not list instances"
[ -z "$EXISTING" ] || [ "$EXISTING" = "null" ] || die "instance '$NAME' already exists: $EXISTING"

AD="$(oci_call iam availability-domain list --compartment-id "$COMPARTMENT" --query 'data[0].name' --raw-output)" \
  || die "could not list availability domains (is the CLI config correct?)"

if [ -z "${SUBNET_ID:-}" ]; then
  SUBNET_ID="$(oci_call network subnet list --compartment-id "$COMPARTMENT" --all \
    --query 'data[?"prohibit-public-ip-on-vnic"==`false` && "lifecycle-state"==`AVAILABLE`] | [0].id' \
    --raw-output)" || die "could not list subnets"
  [ -n "$SUBNET_ID" ] && [ "$SUBNET_ID" != "null" ] \
    || die "no public subnet found. Create one with the VCN wizard ('Create VCN with Internet Connectivity')."
fi

# Latest Ubuntu 24.04 image that runs on each shape (ARM and AMD need different images).
latest_image() {
  oci_call compute image list --compartment-id "$COMPARTMENT" \
    --operating-system "Canonical Ubuntu" --operating-system-version "24.04" --shape "$1" \
    --sort-by TIMECREATED --sort-order DESC --query 'data[0].id' --raw-output
}
IMAGES=""
for shape in $SHAPES; do
  img="$(latest_image "$shape")"
  [ -n "$img" ] && [ "$img" != "null" ] || die "no Ubuntu 24.04 image found for $shape"
  IMAGES="$IMAGES $shape=$img"
done
image_for() { for pair in $IMAGES; do [ "${pair%%=*}" = "$1" ] && echo "${pair#*=}"; done; }

log "Region AD: $AD"
log "Subnet:    $SUBNET_ID"
log "Shapes:    $SHAPES (every ${INTERVAL}s, Ctrl+C to stop)"

attempt=0
while :; do
  for shape in $SHAPES; do
    attempt=$((attempt + 1))
    shape_config=()
    [ "$shape" = "VM.Standard.A1.Flex" ] && shape_config=(--shape-config '{"ocpus":1,"memoryInGBs":6}')

    log "Attempt $attempt: $shape"
    out="$(oci compute instance launch \
      --compartment-id "$COMPARTMENT" \
      --availability-domain "$AD" \
      --display-name "$NAME" \
      --shape "$shape" ${shape_config[@]+"${shape_config[@]}"} \
      --image-id "$(image_for "$shape")" \
      --subnet-id "$SUBNET_ID" \
      --assign-public-ip true \
      --ssh-authorized-keys-file "$SSH_PUB_KEY" \
      --query 'data.id' --raw-output 2>&1)"
    status=$?

    # stderr is merged into $out (CLI warnings may precede the id), so pick the id out of it.
    INSTANCE_ID="$(grep -o 'ocid1\.instance\.[^[:space:]"]*' <<<"$out" | head -1)"
    if [ $status -eq 0 ] && [ -n "$INSTANCE_ID" ]; then
      log "Created $INSTANCE_ID ($shape). Waiting for it to start..."
      # --wait-for-state can return before the new instance is visible, so poll instead.
      for _ in $(seq 1 60); do
        state="$(oci_call compute instance get --instance-id "$INSTANCE_ID" \
          --query 'data."lifecycle-state"' --raw-output)"
        [ "$state" = "RUNNING" ] && break
        sleep 10
      done
      IP="$(oci_call compute instance list-vnics --instance-id "$INSTANCE_ID" \
        --query 'data[0]."public-ip"' --raw-output)"
      log "Running. Public IP: $IP"
      echo
      echo "  ssh -i ${SSH_PUB_KEY%.pub} ubuntu@$IP"
      osascript -e "display notification \"Public IP $IP\" with title \"Oracle VM created\"" 2>/dev/null
      exit 0
    fi

    if grep -qi "capacity" <<<"$out"; then
      log "  out of capacity"
    elif grep -qiE "TooManyRequests|NotAuthenticated|\"status\": (401|429)" <<<"$out"; then
      log "  rate limited or API key not active yet, waiting longer"
      log "    $(grep -E '"(code|message)"' <<<"$out" | tr -s ' ' | tr -d '\n')"
      sleep $((INTERVAL * 3))
    elif grep -qiE "LimitExceeded" <<<"$out"; then
      die "service limit reached for $shape (free quota used up?):
$out"
    else
      die "launch failed:
$out"
    fi
    # Oracle throttles back-to-back launches, so pause after every attempt, not just every round.
    sleep "$INTERVAL"
  done
done

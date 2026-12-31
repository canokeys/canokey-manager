#!/usr/bin/env bash
# Check the virtual key's identity and applet status.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

export CANOKEY_USBIP_WORK_DIR="$work_dir"

source "$script_dir/lib.sh"

section "ckman info"
device_info="$("${CKMAN[@]}" info)"
printf '%s\n' "$device_info"

reported_firmware="$(
  sed -n 's/^Firmware version:[[:space:]]*//p' <<<"$device_info"
)"
reported_firmware="$("$script_dir/firmware.sh" normalize "$reported_firmware")"
if [[ "$reported_firmware" != "$CANOKEY_FIRMWARE_VERSION_NORMALIZED" ]]; then
  echo "ERROR: admin applet reported firmware ${reported_firmware:-missing}, but canokey-usbip selected ${CANOKEY_FIRMWARE_VERSION_NORMALIZED}" >&2
  exit 1
fi
echo "CanoKey firmware identity verified: ${reported_firmware}."

section "ckman info: chip ID"
# The vendor chip-ID command exists on newer firmware; older firmware prints
# <unavailable> instead of failing the read-only info output. Either way the
# line must be present.
grep -Fq "Chip ID:" <<<"$device_info"

section "ckman list"
list_output="$("${CKMAN[@]}" list)"
printf '%s\n' "$list_output"
grep -Fq "CanoKey" <<<"$list_output"

reported_serial="$(sed -n 's/^Serial number:[[:space:]]*//p' <<<"$device_info")"
[[ "$reported_serial" =~ ^[0-9]+$ ]]
serials_output="$("${CKMAN[@]}" list --serials)"
grep -Fxq "$reported_serial" <<<"$serials_output"

# Remove the common --reader NAME suffix to exercise each global selector.
ckman_base=("${CKMAN[@]:0:$((${#CKMAN[@]} - 2))}")
reader_upper="$(tr '[:lower:]' '[:upper:]' <<<"$CANOKEY_PCSC_READER")"
for reader_filter in "$reader_upper" "${CANOKEY_PCSC_READER:1}"; do
  filtered_serials="$("${ckman_base[@]}" --reader "$reader_filter" list --serials)"
  grep -Fxq "$reported_serial" <<<"$filtered_serials"
done
filtered_serials="$("${ckman_base[@]}" --device "$reported_serial" list --serials)"
grep -Fxq "$reported_serial" <<<"$filtered_serials"
if grep -Fvxq "$reported_serial" <<<"$filtered_serials"; then
  echo "ERROR: --device list included a different serial" >&2
  exit 1
fi
all_serials="$("${ckman_base[@]}" list --serials)"
missing_serial=0
while grep -Fxq "$missing_serial" <<<"$all_serials"; do
  missing_serial=$((missing_serial + 1))
done
[[ -z "$("${ckman_base[@]}" --device "$missing_serial" list --serials)" ]]
[[ -z "$("${ckman_base[@]}" --reader nonexistent-ckman-audit-reader list --serials)" ]]

section "ckman config info"
"${CKMAN[@]}" config info
# This harness only selects disposable virtual devices with the known Admin
# PIN. Authenticated reads must work on legacy layouts as well as modern ones.
configuration="$("${CKMAN[@]}" config info --admin-pin 123456)"
printf '%s\n' "$configuration"
grep -Fq 'LED:' <<<"$configuration"
grep -Fq 'Flash usage:' <<<"$configuration"

section "ckman config admin-pin status"
# Read-only verification-state query (empty VERIFY); every catalog firmware
# answers it. The Rust functional suite separately changes the Admin PIN
# through a pseudo-terminal, preserving the prompt-only secret interface.
run_versioned_feature \
  "ckman config admin-pin status" \
  "admin-pin-status" \
  "${CKMAN[@]}" config admin-pin status

section "ckman oath info"
"${CKMAN[@]}" oath info

section "ckman piv info"
"${CKMAN[@]}" piv info

section "ckman openpgp info"
"${CKMAN[@]}" openpgp info

section "ckman fido info"
check_fido_info() {
  local output
  output="$("${CKMAN[@]}" fido info)"
  printf '%s\n' "$output"
  if [[ "$CANOKEY_FIRMWARE_VERSION_NORMALIZED" == 4.0.0 ]]; then
    # The early USB/IP snapshot predates the new SM2 IDs.
    local sm2_id=-65537
    if [[ "${CANOKEY_CORE_SHA:-}" == 6ed34c231ae79f75d906dc1e859ef42a78ab06f5 ]]; then
      sm2_id=-54
    fi
    grep -Fq "SM2 (COSE $sm2_id, CanoKey ID)" <<<"$output"
    for algorithm in Es384 Ed448 MlDsa44 MlDsa65 MlDsa87; do
      grep -Fq "$algorithm" <<<"$output"
    done
  elif grep -Eq 'MlDsa44|Unknown\(-54\)' <<<"$output"; then
    echo "ERROR: CanoKey SM2 algorithm was misidentified" >&2
    return 1
  fi
  case "$CANOKEY_FIRMWARE_VERSION_NORMALIZED" in
    3.*|4.*)
      # Known PIN of the disposable virtual device; authenticate and read
      # the actual configuration on the same PC/SC connection as getInfo.
      output="$("${CKMAN[@]}" fido info --admin-pin 123456)"
      printf '%s\n' "$output"
      if grep -Fq 'SM2 names are inferred' <<<"$output"; then
        echo "ERROR: authenticated SM2 read fell back to inferred names" >&2
        return 1
      fi
      ;;
  esac
}
# FIDO over CCID exists from firmware 1.5.2; on 1.3 the command errors
# cleanly before any I/O, and the matrix reports it UNSUPPORTED instead.
run_versioned_feature \
  "ckman fido info" \
  "fido-pcsc" \
  check_fido_info

echo
echo "Smoke lifecycle passed on firmware ${CANOKEY_FIRMWARE_VERSION_NORMALIZED}."

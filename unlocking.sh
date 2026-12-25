#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export LC_ALL=C

readonly CODENAME="onyx"
readonly ABL_FILE="abl.elf"
readonly TEMP_GPT="gpt_both4.bin"
readonly ORIGINAL_GPT="original_gpt_both4.bin"
readonly UNLOCK_IMAGE="Unlocking-SM8735.img"
readonly BACKUP_A="abl_a.img"
readonly BACKUP_B="abl_b.img"
readonly VERIFY_SCRIPT="full_verify_abl.sh"

readonly ABL_SHA="0b1d075ed98e30e616d26cfb64cd98c7ab28fadb3491eb9d3018a41590316b68"
readonly TEMP_GPT_SHA="788cc25744336341b649c72e2e244e6c776e3d73dfd6c0b21b0211f24bef7485"
readonly ORIGINAL_GPT_SHA="cbf6d415a45b9e67355b05efb9a8a60b485429cae369c209b90c3d53cc358b00"
readonly UNLOCK_IMAGE_SHA="e1e82aa4e4fe64bb7e6dc8f5d2949191bea6bd4549da319f3dd8bf06343a4854"

readonly ADB_READY_TIMEOUT=240
readonly ANDROID_BOOT_TIMEOUT=600
readonly FASTBOOT_TIMEOUT=120
readonly UNLOCK_FASTBOOT_TIMEOUT=180
readonly ABL_PARTITION_SIZE=8388608
readonly MAX_UNLOCK_ATTEMPTS=3

TEMP_FILES=()
BASELINE_SLOT=""
BASELINE_ANTI=""
ABL_SIZE=0

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd -- "$SCRIPT_DIR"

info() { printf '[INFO] %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*" >&2; }
die() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }

cleanup() {
  local file
  if (( ${#TEMP_FILES[@]} > 0 )); then
    for file in "${TEMP_FILES[@]}"; do
      rm -f -- "$file" 2>/dev/null || true
    done
  fi
}
trap cleanup EXIT

confirm_yes() {
  local prompt="$1" answer=""
  if ! read -r -p "$prompt [y/N] " answer; then
    printf '\n' >&2
    return 1
  fi
  [[ "$answer" =~ ^([yY]|[yY][eE][sS])$ ]]
}

run_cmd() {
  local description="$1"
  shift
  info "$description"
  if ! "$@"; then
    die "$description failed"
  fi
}

require_command() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    die "Required command not found: $cmd"
  fi
}

file_size() {
  stat -c %s -- "$1"
}

file_sha256() {
  sha256sum -- "$1" | awk '{ print $1 }'
}

verify_file() {
  local file="$1" expected="$2" actual=""
  if [[ ! -f "$file" || ! -r "$file" ]]; then
    die "Required file is missing or unreadable: $file"
  fi
  if ! actual="$(file_sha256 "$file")"; then
    die "Could not compute SHA-256 for $file"
  fi
  if [[ "$actual" != "$expected" ]]; then
    die "SHA-256 mismatch for $file: expected $expected, got $actual"
  fi
  info "Verified SHA-256 for $file"
}

verify_local_assets() {
  if (( EUID == 0 )); then
    die "Do not run this script as root or with sudo."
  fi
  if [[ ! -t 0 ]]; then
    die "Run this script interactively from a terminal."
  fi
  for cmd in adb fastboot awk bash cmp cut dd grep head mktemp mkdir mv od openssl readelf rm sed sha256sum sha384sum sleep stat strings tr; do
    require_command "$cmd"
  done
  if [[ ! -r "$VERIFY_SCRIPT" ]]; then
    die "Required verifier is missing or unreadable: $VERIFY_SCRIPT"
  fi
  verify_file "$ABL_FILE" "$ABL_SHA"
  verify_file "$TEMP_GPT" "$TEMP_GPT_SHA"
  verify_file "$ORIGINAL_GPT" "$ORIGINAL_GPT_SHA"
  verify_file "$UNLOCK_IMAGE" "$UNLOCK_IMAGE_SHA"
  if ! ABL_SIZE="$(file_size "$ABL_FILE")"; then
    die "Could not determine the size of $ABL_FILE"
  fi
  if [[ ! "$ABL_SIZE" =~ ^[0-9]+$ ]] || (( ABL_SIZE <= 0 )) || (( ABL_SIZE > ABL_PARTITION_SIZE )); then
    die "Invalid $ABL_FILE size for an $ABL_PARTITION_SIZE-byte ABL partition: $ABL_SIZE"
  fi
  info "$ABL_FILE payload size is $ABL_SIZE bytes"

}

adb_require_one() {
  local out="" devices=()
  out="$(adb devices 2>&1 || true)"
  mapfile -t devices < <(printf '%s\n' "$out" | awk '{ sub(/\r$/, ""); if (NF >= 2 && $2 == "device") print $1 }')
  if (( ${#devices[@]} != 1 )); then
    printf '%s\n' "$out" >&2
    die "Expected exactly one authorized ADB device; found ${#devices[@]}."
  fi
}

adb_device_prop() {
  local prop="$1"
  adb shell getprop "$prop" 2>/dev/null | tr -d '\r' | head -n 1 || true
}

check_android_onyx() {
  local device=""
  adb_require_one
  device="$(adb_device_prop ro.product.device)"
  if [[ "$device" != "$CODENAME" ]]; then
    die "Wrong Android product: '${device:-unknown}' (expected $CODENAME)."
  fi
  info "Android product verified: $device"
}

wait_for_android() {
  local timeout="$1" waited=0 out="" count=0
  info "Waiting for exactly one authorized ADB device"
  while (( waited < timeout )); do
    out="$(adb devices 2>&1 || true)"
    count="$(printf '%s\n' "$out" | awk '{ sub(/\r$/, ""); if (NF >= 2 && $2 == "device") n++ } END { print n + 0 }')"
    if (( count == 1 )); then
      return 0
    fi
    if (( count > 1 )); then
      printf '%s\n' "$out" >&2
      warn "Multiple authorized ADB devices detected."
      return 2
    fi
    sleep 2
    waited=$((waited + 2))
  done
  printf '%s\n' "$out" >&2
  return 1
}

wait_for_android_boot() {
  local timeout="$1" waited=0 boot=""
  if ! wait_for_android "$timeout"; then
    return 1
  fi
  while (( waited < timeout )); do
    boot="$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | head -n 1 || true)"
    if [[ "$boot" == "1" ]]; then
      return 0
    fi
    sleep 2
    waited=$((waited + 2))
  done
  return 1
}

wait_for_fastboot() {
  local timeout="$1" waited=0 out="" count=0
  info "Waiting for exactly one fastboot device"
  while (( waited < timeout )); do
    out="$(fastboot devices 2>&1 || true)"
    count="$(printf '%s\n' "$out" | awk '{ sub(/\r$/, ""); if (NF >= 2 && $2 ~ /^fastboot/) n++ } END { print n + 0 }')"
    if (( count == 1 )); then
      return 0
    fi
    if (( count > 1 )); then
      printf '%s\n' "$out" >&2
      warn "Multiple fastboot devices detected."
      return 2
    fi
    sleep 2
    waited=$((waited + 2))
  done
  printf '%s\n' "$out" >&2
  return 1
}

fastboot_getvar() {
  local var="$1" out="" value=""
  if ! out="$(fastboot getvar "$var" 2>&1)"; then
    return 1
  fi
  value="$(printf '%s\n' "$out" | tr -d '\r' | sed -nE "s/^[[:space:]]*(\(bootloader\)[[:space:]]*)?${var}:[[:space:]]*(.*)$/\2/p" | head -n 1 || true)"
  if [[ -z "$value" ]]; then
    return 1
  fi
  printf '%s\n' "$value"
}

preflight_fastboot() {
  local product="" unlocked="" slot="" anti=""
  run_cmd "Rebooting to bootloader" adb reboot bootloader
  if ! wait_for_fastboot "$FASTBOOT_TIMEOUT"; then
    die "Timed out waiting for a fastboot device."
  fi
  if ! product="$(fastboot_getvar product)"; then
    die "Could not read fastboot product."
  fi
  if [[ "$product" != "$CODENAME" ]]; then
    die "Unexpected fastboot product: $product (expected $CODENAME)."
  fi
  if ! unlocked="$(fastboot_getvar unlocked)"; then
    die "Could not read fastboot unlock state."
  fi
  if [[ "$unlocked" != "no" ]]; then
    die "Expected a locked bootloader (unlocked: no), got: $unlocked"
  fi
  if ! slot="$(fastboot_getvar current-slot)"; then
    die "Could not read current slot."
  fi
  if [[ ! "$slot" =~ ^[a-z]$ ]]; then
    die "Unexpected current-slot value: $slot"
  fi
  if ! anti="$(fastboot_getvar anti)"; then
    die "Could not read anti-rollback version."
  fi
  if [[ ! "$anti" =~ ^[0-9]+$ ]]; then
    die "Unexpected anti-rollback value: $anti"
  fi
  BASELINE_SLOT="$slot"
  BASELINE_ANTI="$anti"
  info "Initial fastboot state: product=$product current-slot=$slot unlocked=$unlocked anti=$anti"
  run_cmd "Rebooting to Android" fastboot reboot
  if ! wait_for_android_boot "$ADB_READY_TIMEOUT"; then
    die "Timed out waiting for Android after rebooting from fastboot."
  fi
}

ensure_temp_root() {
  local kernel="" root_out=""
  adb_require_one
  kernel="$(adb shell uname -r 2>/dev/null | tr -d '\r' | head -n 1 || true)"
  if [[ -z "$kernel" ]]; then
    die "Could not read the kernel version."
  fi
  info "Current kernel: $kernel"
  info "Open LSPrivilege (formerly GhostLock), select the profile matching this exact kernel, and activate temporary root."
  while true; do
    root_out="$(adb shell "su -c id" 2>/dev/null | tr -d '\r' || true)"
    if [[ "$root_out" == *"uid=0("* ]]; then
      info "Temporary root verified: $root_out"
      break
    fi
    warn "Temporary root is not active yet."
    if ! read -r -p "Activate LSPrivilege temporary root, then press Enter to recheck (Ctrl-C to abort): " _; then
      die "Aborted while waiting for temporary root."
    fi
  done
  check_android_onyx
}

run_verify() {
  local target="$1" stock="$2"
  printf '\n'
  info "Verifying $target against $stock"
  if ! bash "$VERIFY_SCRIPT" --target "$target" --stock "$stock"; then
    die "ABL verification failed for $target against $stock."
  fi
}

check_backup_basic() {
  local file="$1" size="" cmp_rc=0
  if [[ ! -f "$file" || ! -r "$file" ]]; then
    die "Backup file is missing or unreadable: $file"
  fi
  if ! size="$(file_size "$file")"; then
    die "Could not determine the size of $file"
  fi
  if [[ ! "$size" =~ ^[0-9]+$ ]] || (( size != ABL_PARTITION_SIZE )); then
    die "Backup $file is $size bytes; expected the full $ABL_PARTITION_SIZE-byte ABL partition."
  fi
  cmp -s -n "$ABL_SIZE" -- "$file" "$ABL_FILE" || cmp_rc=$?
  if (( cmp_rc == 0 )); then
    die "Backup $file starts with $ABL_FILE; refusing to use a dump taken after the engineering ABL was written."
  fi
  if (( cmp_rc > 1 )); then
    die "Could not compare $file with $ABL_FILE."
  fi
  info "Backup $file has size $size bytes"
}

validate_backups() {
  local a="$1" b="$2" sa="" sb="" cmp_rc=0
  check_backup_basic "$a"
  check_backup_basic "$b"
  if ! sa="$(file_size "$a")"; then
    die "Could not determine the size of $a"
  fi
  if ! sb="$(file_size "$b")"; then
    die "Could not determine the size of $b"
  fi
  if (( sa != sb )); then
    die "ABL backup sizes differ: $sa versus $sb."
  fi
  sha256sum -- "$a" "$b" || die "Could not checksum the ABL backups."
  run_verify "$a" "$a"
  cmp -s -- "$a" "$b" || cmp_rc=$?
  if (( cmp_rc == 0 )); then
    info "ABL backup slots are byte-identical; one self-verification covers both."
  elif (( cmp_rc == 1 )); then
    run_verify "$b" "$b"
  else
    die "Could not compare $a and $b."
  fi
  run_verify "$ABL_FILE" "$a"
  run_verify "$ABL_FILE" "$b"
}

prepare_backups() {
  local existing_a=0 existing_b=0 tmp_a="" tmp_b="" sa="" sb=""
  if [[ -e "$BACKUP_A" ]]; then
    existing_a=1
  fi
  if [[ -e "$BACKUP_B" ]]; then
    existing_b=1
  fi
  if (( existing_a || existing_b )); then
    if (( ! (existing_a && existing_b) )); then
      die "Only one of $BACKUP_A and $BACKUP_B exists. Refusing to overwrite; restore the missing backup or move the existing one aside."
    fi
    check_backup_basic "$BACKUP_A"
    check_backup_basic "$BACKUP_B"
    sha256sum -- "$BACKUP_A" "$BACKUP_B" || die "Could not checksum existing backups."
    if ! confirm_yes "Reuse existing stock ABL backups $BACKUP_A and $BACKUP_B?"; then
      die "Aborted. Existing backups were not changed."
    fi
    validate_backups "$BACKUP_A" "$BACKUP_B"
    return 0
  fi
  tmp_a="${BACKUP_A}.tmp.$$"
  tmp_b="${BACKUP_B}.tmp.$$"
  TEMP_FILES+=("$tmp_a" "$tmp_b")
  run_cmd "Backing up stock abl_a to /sdcard/abl_a.img" adb shell "su -c 'dd if=/dev/block/by-name/abl_a of=/sdcard/abl_a.img bs=4096 conv=fsync'"
  run_cmd "Backing up stock abl_b to /sdcard/abl_b.img" adb shell "su -c 'dd if=/dev/block/by-name/abl_b of=/sdcard/abl_b.img bs=4096 conv=fsync'"
  run_cmd "Pulling abl_a backup" adb pull /sdcard/abl_a.img "$tmp_a"
  run_cmd "Pulling abl_b backup" adb pull /sdcard/abl_b.img "$tmp_b"
  check_backup_basic "$tmp_a"
  check_backup_basic "$tmp_b"
  if ! sa="$(file_size "$tmp_a")"; then
    die "Could not determine the size of $tmp_a"
  fi
  if ! sb="$(file_size "$tmp_b")"; then
    die "Could not determine the size of $tmp_b"
  fi
  if (( sa != sb )); then
    die "ABL backup sizes differ: $sa versus $sb."
  fi
  mv -- "$tmp_a" "$BACKUP_A" || die "Could not save $BACKUP_A"
  mv -- "$tmp_b" "$BACKUP_B" || die "Could not save $BACKUP_B"
  info "Saved stock ABL backups as $BACKUP_A and $BACKUP_B"
  validate_backups "$BACKUP_A" "$BACKUP_B"
}

verify_engineering_abl() {
  run_verify "$ABL_FILE" "$BACKUP_A"
  run_verify "$ABL_FILE" "$BACKUP_B"
}

readback_and_pull() {
  local slot="$1" name="$2"
  rm -f -- "$name"
  run_cmd "Reading back $slot ($ABL_SIZE bytes)" adb shell "su -c 'dd if=/dev/block/by-name/$slot of=/sdcard/$name bs=1 count=$ABL_SIZE conv=fsync'"
  run_cmd "Pulling /sdcard/$name" adb pull "/sdcard/$name" "$name"
}

verify_readback() {
  local file="$1" size="" hash=""
  if [[ ! -f "$file" || ! -r "$file" ]]; then
    die "Readback file is missing or unreadable: $file"
  fi
  if ! size="$(file_size "$file")"; then
    die "Could not determine the size of $file"
  fi
  if (( size != ABL_SIZE )); then
    die "Readback $file has size $size bytes; expected $ABL_SIZE bytes."
  fi
  if ! hash="$(file_sha256 "$file")"; then
    die "Could not compute SHA-256 for $file"
  fi
  if [[ "$hash" != "$ABL_SHA" ]]; then
    die "Readback SHA-256 mismatch for $file: got $hash"
  fi
  info "Verified readback $file ($size bytes)"
}

write_and_verify_abl() {
  info "Writing engineering ABL. Do not reboot until both slots are verified."
  run_cmd "Pushing $ABL_FILE to /data/local/tmp/abl.elf" adb push "$ABL_FILE" /data/local/tmp/abl.elf
  run_cmd "Writing engineering ABL to abl_a" adb shell "su -c 'dd if=/data/local/tmp/abl.elf of=/dev/block/by-name/abl_a bs=4096 conv=fsync'"
  run_cmd "Writing engineering ABL to abl_b" adb shell "su -c 'dd if=/data/local/tmp/abl.elf of=/dev/block/by-name/abl_b bs=4096 conv=fsync'"
  readback_and_pull abl_a chk_a.img
  readback_and_pull abl_b chk_b.img
  sha256sum -- chk_a.img chk_b.img "$ABL_FILE" || die "Could not checksum the ABL readbacks."
  verify_readback chk_a.img
  verify_readback chk_b.img
  info "Both ABL slots contain the verified engineering image."
}

fastboot_with_retry() {
  local label="$1"
  shift
  local attempt
  for (( attempt=1; attempt<=3; attempt++ )); do
    if "$@"; then
      return 0
    fi
    warn "$label failed on attempt $attempt/3."
    sleep 2
  done
  return 1
}

restore_stock_images() {
  local failed=0
  fastboot_with_retry "Flashing official GPT" fastboot flash partition:4 "$ORIGINAL_GPT" || failed=1
  fastboot_with_retry "Restoring stock ABL slot a" fastboot flash abl_a "$BACKUP_A" || failed=1
  fastboot_with_retry "Restoring stock ABL slot b" fastboot flash abl_b "$BACKUP_B" || failed=1
  return "$failed"
}

recover_stock_images() {
  warn "Attempting to restore official GPT and stock ABL backups."
  if restore_stock_images; then
    info "Official GPT and stock ABL backups restored."
    if ! fastboot reboot; then
      warn "Could not reboot automatically; reboot the phone manually."
    fi
    return 0
  fi
  warn "Could not fully restore official GPT and stock ABL. Keep the phone in fastboot and resolve the error before continuing."
  return 1
}

abort_unlock_phase() {
  printf '[ERROR] %s\n' "$1" >&2
  recover_stock_images || true
  exit 1
}

enter_unlock_fastboot() {
  local product="" unlocked="" slot="" anti=""
  run_cmd "Rebooting to bootloader" adb reboot bootloader
  if ! wait_for_fastboot "$FASTBOOT_TIMEOUT"; then
    die "Timed out waiting for fastboot. If the phone is in fastboot, reconnect it and restore the official GPT and stock ABL backups."
  fi
  if ! product="$(fastboot_getvar product)"; then
    die "Could not read fastboot product. Refusing to continue."
  fi
  if [[ "$product" != "$CODENAME" ]]; then
    die "Unexpected fastboot product: $product. Refusing to continue."
  fi
  if ! unlocked="$(fastboot_getvar unlocked)"; then
    abort_unlock_phase "Could not read unlock state in fastboot."
  fi
  if [[ "$unlocked" != "no" ]]; then
    abort_unlock_phase "Expected unlocked: no before unlock, got: $unlocked"
  fi
  if ! slot="$(fastboot_getvar current-slot)"; then
    abort_unlock_phase "Could not read current slot in fastboot."
  fi
  if [[ "$slot" != "$BASELINE_SLOT" ]]; then
    abort_unlock_phase "Current slot changed from $BASELINE_SLOT to $slot."
  fi
  if ! anti="$(fastboot_getvar anti)"; then
    abort_unlock_phase "Could not read anti-rollback value in fastboot."
  fi
  if [[ "$anti" != "$BASELINE_ANTI" ]]; then
    abort_unlock_phase "Anti-rollback changed from $BASELINE_ANTI to $anti."
  fi
  info "Pre-unlock fastboot state verified."
}

unlock_device() {
  local attempt product="" unlocked=""
  for (( attempt=1; attempt<=MAX_UNLOCK_ATTEMPTS; attempt++ )); do
    info "Unlock attempt $attempt/$MAX_UNLOCK_ATTEMPTS"
    if ! fastboot erase frp; then
      abort_unlock_phase "fastboot erase frp failed. The device is not in the required state."
    fi
    if ! fastboot flash partition:4 "$TEMP_GPT"; then
      abort_unlock_phase "Failed to flash the temporary GPT."
    fi
    info "Booting the unlock payload. The screen may turn black or garbled."
    info "Wait about 20 seconds, then hold Power + Volume Down to reboot into fastboot."
    if ! fastboot boot "$UNLOCK_IMAGE"; then
      abort_unlock_phase "Failed to boot the unlock payload."
    fi
    if ! wait_for_fastboot "$UNLOCK_FASTBOOT_TIMEOUT"; then
      die "Timed out waiting for fastboot after the unlock payload. If the screen is black, hold Power + Volume Down until fastboot appears, reconnect, and restore the official GPT and stock ABL backups."
    fi
    if ! product="$(fastboot_getvar product)"; then
      die "Could not read fastboot product after the unlock payload. Refusing to continue."
    fi
    if [[ "$product" != "$CODENAME" ]]; then
      die "Unexpected fastboot product after the unlock payload: $product. Refusing to continue."
    fi
    if ! unlocked="$(fastboot_getvar unlocked)"; then
      abort_unlock_phase "Could not read unlock state after the unlock payload."
    fi
    if [[ "$unlocked" == "yes" ]]; then
      info "Bootloader unlock verified: unlocked: yes"
      return 0
    fi
    if [[ "$unlocked" != "no" ]]; then
      warn "Unexpected unlocked value: $unlocked"
    fi
    if (( attempt < MAX_UNLOCK_ATTEMPTS )); then
      if confirm_yes "Bootloader is not unlocked yet. Retry the unlock step?"; then
        continue
      fi
    fi
    abort_unlock_phase "Bootloader unlock did not complete."
  done
  abort_unlock_phase "Bootloader unlock failed after $MAX_UNLOCK_ATTEMPTS attempts."
}

restore_after_unlock() {
  if ! restore_stock_images; then
    die "Failed to restore $ORIGINAL_GPT, $BACKUP_A, and $BACKUP_B. Keep the phone in fastboot; do not erase or reboot."
  fi
  info "Official GPT and stock ABL restored."
  if ! fastboot_with_retry "Erasing userdata" fastboot erase userdata; then
    die "Failed to erase userdata. Official GPT and stock ABL are restored; do not reboot until this is resolved."
  fi
  if ! fastboot_with_retry "Erasing metadata" fastboot erase metadata; then
    die "Failed to erase metadata. Official GPT and stock ABL are restored; do not reboot until this is resolved."
  fi
}

verify_final_fastboot_state() {
  local product="" unlocked="" slot="" anti=""
  if ! product="$(fastboot_getvar product)"; then
    die "Could not verify final fastboot product."
  fi
  if [[ "$product" != "$CODENAME" ]]; then
    die "Final product mismatch: $product"
  fi
  if ! unlocked="$(fastboot_getvar unlocked)"; then
    die "Could not verify final unlock state."
  fi
  if [[ "$unlocked" != "yes" ]]; then
    die "Final unlock state is $unlocked; expected yes."
  fi
  if ! slot="$(fastboot_getvar current-slot)"; then
    die "Could not verify final current slot."
  fi
  if [[ "$slot" != "$BASELINE_SLOT" ]]; then
    die "Final current slot $slot differs from baseline $BASELINE_SLOT."
  fi
  if ! anti="$(fastboot_getvar anti)"; then
    die "Could not verify final anti-rollback value."
  fi
  if [[ "$anti" != "$BASELINE_ANTI" ]]; then
    die "Final anti-rollback value $anti differs from baseline $BASELINE_ANTI."
  fi
  info "Final fastboot state verified: product=$product unlocked=$unlocked current-slot=$slot anti=$anti"
}

main() {
  printf 'Redmi Turbo 4 Pro (%s) bootloader unlock\n\n' "$CODENAME"
  printf 'Requires LSPrivilege temporary root and exactly one connected device.\n'
  printf 'Unlocking erases all data. Never relock the bootloader.\n\n'
  verify_local_assets
  adb_require_one
  check_android_onyx
  preflight_fastboot
  check_android_onyx
  ensure_temp_root
  prepare_backups
  verify_engineering_abl
  if ! confirm_yes "Write the engineering ABL to both slots and continue?"; then
    die "Aborted before writing the ABL. The device was not modified."
  fi
  write_and_verify_abl
  enter_unlock_fastboot
  unlock_device
  restore_after_unlock
  verify_final_fastboot_state
  run_cmd "Rebooting to Android" fastboot reboot
  if ! wait_for_android_boot "$ANDROID_BOOT_TIMEOUT"; then
    die "Android did not finish booting. Official GPT and stock ABL were restored and the bootloader is unlocked; flash matching stock firmware. Do not relock."
  fi
  check_android_onyx
  info "Success: bootloader unlocked, official GPT and stock ABL restored, and Android booted."
  info "Leave the bootloader unlocked. Never relock it."
}

main "$@"

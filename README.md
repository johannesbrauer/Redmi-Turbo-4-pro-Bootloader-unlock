# Redmi Turbo 4 Pro bootloader unlock (Linux)

Tested successfully on **Redmi Turbo 4 Pro** (`onyx`, `25053RT47C`, SM8735), starting from CN HyperOS `OS3.0.303.0.WOLCNXM` (version `3.0.303.0`).

These steps use **LSPrivilege temporary root** and can be done manually with the `adb`/`fastboot` commands below or automated with `./unlocking.sh`. The script is interactive, refuses non-`onyx` devices, runs the checks and recovery described below, never runs a full firmware package flash, and never locks the bootloader. The procedure is specific to this model, but should also work on other or newer software versions as long as temporary root can be gained and the anti-rollback (ARB) values are compatible (see section 6).

The scripts, this guide, and the reference hashes are in this repository. The binaries are not hosted here; obtain them from the original Chinese repository as noted below. Stock `abl_a.img` and `abl_b.img` backups are created from your phone below and are not published. HyperOS firmware packages are not redistributed here; download a matching stock package for `onyx` from [Xiaomi Firmware Updater](https://xmfirmwareupdater.com/hyperos/onyx/), a third-party archive of official Xiaomi firmware. The commands use the filenames directly and assume the downloaded files are together.

This project was inspired by the Chinese SM8735 unlock repository, [2026-Xiaomi-Bootloader-Unlock-Tool-by-JiGuang](https://github.com/c8e-3d1a/2026-Xiaomi-Bootloader-Unlock-Tool-by-JiGuang---Support-8E5-8E-8G3-8G2-8sG4-8sG3-MTK-X9-X8-). The same general steps should also work on other devices that have a leaked engineering ABL or a leaked engineering ROM, provided the model and product checks, partition size, file hashes, verifier assumptions, temporary-root method, and anti-rollback values are validated for that device first. The `unlocking.sh` script in this repository is specific to `onyx` and must not be used unchanged on another model.

> [!WARNING]
> **BINARIES NOT HOSTED HERE**
>
> The binary files are not included in this repository or its releases, since redistributing them could risk a takedown of my GitHub account. Download them from the [original Chinese repository](https://github.com/c8e-3d1a/2026-Xiaomi-Bootloader-Unlock-Tool-by-JiGuang---Support-8E5-8E-8G3-8G2-8sG4-8sG3-MTK-X9-X8-). I used those binaries for the tested unlock. Verify every SHA-256 hash listed below before flashing anything.

> [!CAUTION]
> **WARNING: USE AT YOUR OWN RISK**
>
> This project, including the guide, scripts, and provided files, is supplied "as is" without warranty of any kind. I am not responsible for any damage, data loss, bricked devices, voided warranties, or other consequences resulting from its use. By continuing, you accept full responsibility for your device and actions.

> [!CAUTION]
> **CRITICAL**
> - Unlocking erases all data.
> - There is no auth-free EDL/firehose for this device. An incorrect ABL or GPT write can hard-brick the phone.
> - Never relock the bootloader, never run `fastboot oem lock` or `flash_all_lock.sh`, and never touch `lk`/`lk2`.
> - Do not interrupt ABL/GPT writes. Stop if any verification fails.

## Files used

- `abl.elf` (from the original Chinese repository): engineering ABL written to both slots.
- `gpt_both4.bin` (from the original Chinese repository): temporary GPT used only during unlock.
- `original_gpt_both4.bin` (from the original Chinese repository): official GPT to restore after unlock.
- `Unlocking-SM8735.img` (from the original Chinese repository): unlock payload.
- `newOS_abl.elf` (from the original Chinese repository): copy of the tested Global `OS3.0.303.0.WOLMIXM` ABL.
- `full_verify_abl.sh` (repository): read-only ABL verifier.
- `unlocking.sh` (repository): optional interactive automation for sections 1-5 and 7; it requires LSPrivilege temporary root and does not flash a full firmware package.
- `abl_a.img`, `abl_b.img` (created from your phone below): stock ABL backups, 8,388,608 bytes each. These are not published.
- Matching stock HyperOS firmware package (not provided): download for `onyx` from [Xiaomi Firmware Updater](https://xmfirmwareupdater.com/hyperos/onyx/). Its `flash_all.sh` performs the firmware flash.

### Original repository filenames

The flat filenames used here correspond to these paths in the original Chinese repository:

| Filename used here | Original repository path |
| --- | --- |
| `abl.elf` | `main/onyx/abl.elf` |
| `gpt_both4.bin` | `main/onyx/gpt_both4.bin` (temporary unlock GPT) |
| `original_gpt_both4.bin` | `gpt/onyx/gpt_both4.bin` (official restore GPT, renamed here) |
| `Unlocking-SM8735.img` | `main/Unlocking-SM8735.img` |
| `newOS_abl.elf` | `newOS_abl.elf` (matches `images/abl.elf` in the tested Global firmware) |

`abl_a.img`, `abl_b.img`, `chk_a.img`, and `chk_b.img` are not from the original repository; they are created from your own phone.

## 1. Preflight checks

Use Linux `adb` and `fastboot` from your PATH. The verifier also needs OpenSSL, binutils, and PCRE-capable `grep`.

Enable USB debugging and authorize the PC. Check the device and record its current state:

```bash
adb devices
adb shell getprop ro.product.device
adb shell uname -r
adb reboot bootloader
fastboot devices
fastboot getvar product
fastboot getvar current-slot
fastboot getvar unlocked
fastboot getvar anti
fastboot reboot
```

`ro.product.device` and `product` must both be `onyx`; record `current-slot` and `anti`. `unlocked` should initially be `no`. The kernel from `uname -r` must exactly match an LSPrivilege-supported profile. **Abort** on wrong product, non-matching kernel, or unexpected `anti`.

## 2. Temporary root and ABL backup

Open LSPrivilege (formerly GhostLock), select the kernel-matched profile, acquire temporary root, and verify it:

```bash
adb shell "su -c id"
```

Expected: `uid=0(root)`. Root disappears on reboot, so finish sections 2 and 3 and the ABL writes/readbacks in section 4 before rebooting to fastboot.

Push the engineering ABL and back up both stock ABL slots:

```bash
adb push abl.elf /data/local/tmp/abl.elf
adb shell "su -c 'dd if=/dev/block/by-name/abl_a of=/sdcard/abl_a.img bs=4096 conv=fsync'"
adb shell "su -c 'dd if=/dev/block/by-name/abl_b of=/sdcard/abl_b.img bs=4096 conv=fsync'"
adb pull /sdcard/abl_a.img abl_a.img
adb pull /sdcard/abl_b.img abl_b.img
sha256sum abl_a.img abl_b.img
```

Keep copies of both backups off the phone. Each backup must be exactly 8,388,608 bytes (the full ABL partition); a short read is not valid. The slots can differ; do not assume they are identical. **Do not continue** without both complete backups.

## 3. Verify ABL images

Sanity-test the verifier, then check the engineering ABL against both stock backups:

```bash
./full_verify_abl.sh --target abl_a.img --stock abl_a.img
./full_verify_abl.sh --target abl.elf --stock abl_a.img
./full_verify_abl.sh --target abl.elf --stock abl_b.img
```

Use `--stock abl_b.img` for the sanity test too if the slots differ. `PASS` means the ELF layout, MBN hash table, certificate chain/root CA, RSA/ECDSA signature, and device-binding fields match your stock image. It does **not** check anti-rollback. Any `FAIL`: stop; review any `WARN`.

## 4. Write engineering ABL and unlock

Write the engineering ABL to both slots, read both back, and compare hashes. Set the readback length to the payload size, not the full partition size; here it is 335,672 bytes:

```bash
ABL_SIZE=$(stat -c %s abl.elf)
printf '%s\n' "$ABL_SIZE"
adb shell "su -c 'dd if=/data/local/tmp/abl.elf of=/dev/block/by-name/abl_a bs=4096 conv=fsync'"
adb shell "su -c 'dd if=/data/local/tmp/abl.elf of=/dev/block/by-name/abl_b bs=4096 conv=fsync'"
adb shell "su -c 'dd if=/dev/block/by-name/abl_a of=/sdcard/chk_a.img bs=1 count=$ABL_SIZE conv=fsync'"
adb shell "su -c 'dd if=/dev/block/by-name/abl_b of=/sdcard/chk_b.img bs=1 count=$ABL_SIZE conv=fsync'"
adb pull /sdcard/chk_a.img chk_a.img
adb pull /sdcard/chk_b.img chk_b.img
sha256sum chk_a.img chk_b.img abl.elf
```

`ABL_SIZE` must print `335672`, and both readback files must be that size. All three hashes must equal `0b1d075ed98e30e616d26cfb64cd98c7ab28fadb3491eb9d3018a41590316b68`. If not, **do not reboot**; stop and investigate.

Then enter fastboot and run the unlock step:

```bash
adb reboot bootloader
fastboot getvar product
fastboot getvar anti
fastboot getvar unlocked
fastboot erase frp
fastboot flash partition:4 gpt_both4.bin
fastboot boot Unlocking-SM8735.img
```

`product` must be `onyx`, and `erase frp` must succeed. **If `erase frp` fails, stop**: the device is not in the required state.

After booting the unlock payload, the screen may be black or garbled. The `fastboot boot` command may wait until the phone reboots. Wait about 20 seconds, then hold **Power + Volume Down** to force-reboot into fastboot. Verify:

```bash
fastboot getvar unlocked
```

Expected: `unlocked: yes`. If not, stay in fastboot and retry from `fastboot erase frp`; if it still fails, restore `original_gpt_both4.bin` and the stock ABL backups, then stop.

## 5. Restore official GPT and ABL

Immediately after `unlocked: yes`:

```bash
fastboot flash partition:4 original_gpt_both4.bin
fastboot flash abl_a abl_a.img
fastboot flash abl_b abl_b.img
fastboot erase userdata
fastboot erase metadata
fastboot reboot
```

Every command must succeed. The phone should boot to Android setup; if it does not, flash matching stock or Global firmware as below. **Leave the bootloader unlocked.**

## 6. Flash original or Global firmware

Restore the official GPT and stock ABL backups first. Download a matching stock `onyx` HyperOS package from [Xiaomi Firmware Updater](https://xmfirmwareupdater.com/hyperos/onyx/). Firmware packages are not redistributed in this repository or its releases. Global `flash_all.sh` does **not** flash GPT.

For the tested Global firmware (`OS3.0.303.0.WOLMIXM`), verify its ABL and check rollback protection:

```bash
./full_verify_abl.sh --target newOS_abl.elf --stock abl_a.img
```

`newOS_abl.elf` is the tested build's ABL. It must `PASS` (repeat against `abl_b.img` if slots differ) and its hash must match `67eb4f34a5c7df978ba925cf0c6f4ddbad838a07b0c7a53d0fd8943963a44c36`. For a different downloaded build, verify that package's own `images/abl.elf` against the stock backups instead; the pinned `newOS_abl.elf` hash applies only to the tested build. Check the downloaded package's `images/anti_version.txt` and the device `anti`; both were `1` in this run.

The Global `flash_all.sh` checks `product: onyx` and anti-rollback, flashes the full firmware including `abl_ab`, erases userdata, sets active slot `a`, and reboots. Extract the downloaded Global package and run its `flash_all.sh` from the extracted package root:

```bash
./flash_all.sh
```

Do **not** manually flash the Global package's own GPT file; its hash differs from `original_gpt_both4.bin`, and the script does not use it. **Never run `flash_all_lock.sh`**; it ends with `fastboot oem lock`.

For original CN firmware (`OS3.0.303.0.WOLCNXM`), download the matching CN package from the same site and use the same checks: official GPT restored, stock ABL verified, compatible `anti`, and no lock command. Do not cross-flash ABL or GPT from another build.

Anti-rollback warning: `flash_all.sh` only aborts when the **device** anti is greater than the **package** anti. Flashing a package with a higher anti than the device can permanently raise anti. Never downgrade or force an ARB mismatch.

## 7. Final verification

In fastboot, confirm:

```bash
fastboot getvar product
fastboot getvar unlocked
fastboot getvar anti
fastboot getvar current-slot
```

Expect `product: onyx`, `unlocked: yes`, `anti` unchanged (`1` here), and the slot set by the firmware (`a` for `flash_all.sh`). In Android, confirm the expected build version (Global: `OS3.0.303.0.WOLMIXM`). Never relock.

## Appendix: scripts and reference hashes

- `full_verify_abl.sh`: used above; read-only; requires bash >= 4, coreutils, binutils, OpenSSL, and `grep -P`.
- `unlocking.sh`: optional interactive Linux automation for sections 1-5 and 7. It requires LSPrivilege temporary root, accepts only one authorized `onyx` device, checks the hashes of every image it uses, validates full-size stock backups and ABL signatures, verifies both ABL readbacks at payload length, and attempts to restore the official GPT and stock ABL if the unlock phase fails. It never flashes a full ROM/firmware package and never runs a lock command. You must still activate temporary root when prompted and follow the Power + Volume Down prompt after booting the unlock payload.
- `newOS_abl.elf`: identical to `images/abl.elf` from the tested Global `OS3.0.303.0.WOLMIXM` package.

Reference SHA-256 values from this successful run:

| File | SHA-256 |
| --- | --- |
| `abl.elf` (and readbacks `chk_a.img`, `chk_b.img`) | `0b1d075ed98e30e616d26cfb64cd98c7ab28fadb3491eb9d3018a41590316b68` |
| `abl_a.img` (stock backup) | `260d23797ff84348e266c0405a4add0ff79c38178dc96a10ca9c12e4efc4db85` |
| `abl_b.img` (stock backup) | `ffafd92cca9bd35634994eea3442c8aadd3d3af11a9c1788e718207622b1fd21` |
| `newOS_abl.elf` (Global ABL) | `67eb4f34a5c7df978ba925cf0c6f4ddbad838a07b0c7a53d0fd8943963a44c36` |
| `gpt_both4.bin` (temporary unlock GPT) | `788cc25744336341b649c72e2e244e6c776e3d73dfd6c0b21b0211f24bef7485` |
| `original_gpt_both4.bin` (official restore GPT) | `cbf6d415a45b9e67355b05efb9a8a60b485429cae369c209b90c3d53cc358b00` |
| Global package GPT file (do not manually flash) | `63ab338ad07d3d69d8294310b9b587ef0898d2c3772b55a58bad7a4635609ab5` |
| `Unlocking-SM8735.img` | `e1e82aa4e4fe64bb7e6dc8f5d2949191bea6bd4549da319f3dd8bf06343a4854` |

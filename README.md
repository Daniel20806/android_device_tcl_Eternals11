# TWRP 12.1 Device Tree for TCL NXTPAPER 11 (MT8788 / Eternals11)

Minimal bring-up TWRP 12.1 device tree for TCL NXTPAPER 11 (MediaTek MT8788 / MT6771 platform, codename `Eternals11`).

## Hardware & Partition Summary

| Item | Value |
| --- | --- |
| Device / Codename | TCL NXTPAPER 11 (`Eternals11` / board `eternals_11`) |
| SoC / Platform | MediaTek MT8788 (`mt6771`) |
| Architecture | `arm64-v8a` / `armeabi-v7a` |
| Boot Header Version | v2 (`page_size=2048`, `header_size=1660`) |
| Kernel / Ramdisk / Tags / DTB Addr | `0x40080000` / `0x55000000` / `0x54000000` / `0x54000000` |
| Recovery Partition Size | Exact `67108864` bytes (64 MiB, non-A/B) with `AVB0` + `AVBf` Footer |
| Ramdisk Ceiling | Strictly `< 16777216` bytes (16 MiB) below `0x56000000` LK |
| Ramdisk Compression | GZIP (`1f8b`) only (`CONFIG_RD_GZIP=y`; LZMA/LZ4 prohibited) |
| Super Partition Size | `9671540736` bytes (`main` group max `9669443584` bytes) |
| USB UDC Controller | MediaTek `mtu3` (`sys.usb.controller=usb0`, ConfigFS) |
| Display / Backlight | `portrait_hdpi`, `RGBX_8888`, `/sys/class/leds/lcd-backlight/brightness` (max `4095`, default `2048`) |

## v1 Minimal Bring-up Verification Results

Hardware-verified on TCL NXTPAPER 11 (`twrp_Eternals11_test3_adb.img`):

### Working
- v1.5 custom kernel boot and stability
- Display rendering (`RGBX_8888`, `portrait_hdpi`) and LCD backlight control (`0..4095`, default `2048`)
- Touchscreen input (built-in Eternals11 drivers + stock `recovery_dtbo.img`)
- USB ADB & ADB Sideload via MediaTek `mtu3` (`usb0` ConfigFS, with `mtp,adb` fallback; MTP disabled in v1)
- Dynamic partitions inside `super` (`system` EROFS/EXT4, `vendor`, `product`, `odm`, `oem`, `preload`)
- MicroSD (`/external_sd`, `vfat`/`exfat`) and USB-OTG (`/usb_otg`) mounting

### Known Limitations (Expected in v1)
- `/data` uses Android Metadata Encryption (`dm-default-key` via `/metadata/vold/metadata_encryption` + `fileencryption=aes-256-xts:aes-256-cts:v2`).
- v1 intentionally omits vendor keymaster/gatekeeper/vold decryption blobs so the GZIP ramdisk stays strictly below the 16 MiB boundary. Seeing encrypted ciphertext under `/data` is expected v1 behavior; decryption support is deferred to v2.

## Critical Technical Notes (LK Crash Root Causes & 16 MiB Boundary)

1. **`lk_crash #1` — Ramdisk-to-LK Memory Overlap (`0x55000000` vs `0x56000000`) & DTB Format**
   - Boot Image Header v2 loads the recovery ramdisk at `0x55000000`, while MediaTek LK itself resides at `0x56000000`.
   - The gap is strictly `16,777,216` bytes (16 MiB). Any GZIP ramdisk `>= 16 MiB` overwrites LK in RAM and triggers an immediate `lk_crash`.
   - Because the v1.5 kernel enables only `CONFIG_RD_GZIP=y`, switching to LZMA or LZ4 is prohibited. Ramdisk size MUST be controlled via slimming (`TW_EXCLUDE_TWRPAPP`, `TW_EXCLUDE_NANO`, `TW_EXCLUDE_BASH`, `TW_EXTRA_LANGUAGES := false`) and the CI `gzip -9` + `terminfo`/zero-ref library guardrail (`scripts/finalize_recovery.py`, triggered at `>= 15 MiB`).
   - MediaTek LK also expects `dtb` to be wrapped in a 4-byte aligned `d7b7ab1e` DT Table (`113,616` B wrapping the `113,552` B v1.5 FDT) rather than a raw unaligned `d00dfeed` FDT.

2. **`lk_crash #2` — Missing 64 MiB AVB 2.0 Hash Footer (`AVB0` + `AVBf`)**
   - MediaTek LK validates the trailing 64-byte `AVBf` footer and `AVB0` VBMeta header on the 64 MiB recovery partition; flashing an unpadded/unsigned recovery image crashes LK prior to kernel boot.
   - `BoardConfig.mk` enables `BOARD_AVB_ENABLE := true` (`SHA256_RSA2048`, rollback index `0`), and `scripts/finalize_recovery.py` automatically ensures every release artifact is padded and signed to exact `67,108,864` bytes using an ephemeral RSA-2048 key generated at runtime (no private keys are ever committed to Git).

3. **USB / ADB Controller (`usb0`)**
   - The Eternals11 hardware exposes its USB gadget controller as `usb0` (MediaTek `mtu3`), not the legacy MUSB controller name.
   - `TW_EXCLUDE_DEFAULT_USB_INIT := true`, `system.prop`, `init.recovery.mt6771.rc`, `init.recovery.mt8788.rc`, and `init.recovery.usb.rc` all target `usb0` via ConfigFS.

## Safe Flashing Instructions

Always flash from bootloader `fastboot` mode and boot recovery via hardware keys:

```bash
fastboot flash recovery recovery.img
fastboot reboot
```

- Immediately hold the hardware recovery key combination (**Power + Volume Up**) during reboot to enter TWRP.
- **Do NOT run `fastboot reboot recovery` directly** on this MediaTek LK bootloader; perform a normal `fastboot reboot` and enter recovery using the physical buttons.

## Prebuilt Kernel Artifacts

- `prebuilt/Image.gz` — v1.5 compiled ARM64 kernel image (`CONFIG_RD_GZIP=y`)
- `prebuilt/dtb/eternals_11.dtb` — 4-byte aligned `d7b7ab1e` DT Table (`113,616` bytes, inner v1.5 FDT `113,552` bytes)
- `prebuilt/recovery_dtbo.img` — stock recovery DTBO overlay (`d7b7ab1e`) for display/touch/backlight

## Local Build Instructions

```bash
repo init --depth=1 -u https://github.com/minimal-manifest-twrp/platform_manifest_twrp_aosp.git -b twrp-12.1
repo sync -c --no-clone-bundle --no-tags --optimized-fetch --prune --force-sync -j$(nproc --all)

# Place this repository at device/tcl/Eternals11/
export ALLOW_MISSING_DEPENDENCIES=true
source build/envsetup.sh
lunch twrp_Eternals11-eng
mka recoveryimage -j$(nproc --all)

# Finalize (16 MiB GZIP guardrail, 64 MiB AVB footer, strict assertions)
python3 device/tcl/Eternals11/scripts/finalize_recovery.py \
  --input out/target/product/Eternals11/recovery.img \
  --output recovery_final_64m.img \
  --twrp-work-dir "$PWD" \
  --require-avbtool
```

## Cloud Build (GitHub Actions)

`.github/workflows/build-twrp.yml` (plain text) provides:
- Manual builds via `workflow_dispatch` and tagged Releases on `v*` pushes
- Runner disk cleanup (`>= 40 GB` free space check) and ephemeral AVB key preparation (zero secrets in Git)
- Automated post-build guardrail via `scripts/finalize_recovery.py`:
  - Auto-slimming + ELF `DT_NEEDED` check + `gzip -9` repack if ramdisk `>= 15 MiB`
  - Automatic 64 MiB `AVB0` + `AVBf` signing via `avbtool add_hash_footer`
  - Hard CI assertions: exact `67,108,864` B size, Header v2 offsets & SHA-1 `id`, GZIP `1f8b` ramdisk `< 16,777,216` B with LK headroom report, zero legacy MUSB references + `sys.usb.controller=usb0`, `d7b7ab1e` DTBO/DTB with 4-byte aligned inner FDT, and `avbtool verify_image` pass
- Artifact upload (`recovery.img` + `SHA256SUMS.txt`)

# TWRP 12.1 Device Tree for TCL NXTPAPER 11 (MT8788 / Eternals11)

Minimal bring-up TWRP 12.1 device tree for TCL NXTPAPER 11 (MediaTek MT8788 / MT6771 platform, codename `Eternals11`).

## Hardware & Partition Summary

| Item | Value |
| --- | --- |
| Device / Codename | TCL NXTPAPER 11 (`Eternals11` / board `eternals_11`) |
| SoC / Platform | MediaTek MT8788 (`mt6771`) |
| Architecture | `arm64-v8a` / `armeabi-v7a` |
| Boot Header Version | v2 (`page_size=2048`) |
| Kernel / Ramdisk / Tags / DTB Addr | `0x40080000` / `0x55000000` / `0x54000000` / `0x54000000` |
| Recovery Partition Size | `67108864` bytes (64 MiB, non-A/B) |
| Super Partition Size | `9671540736` bytes (`main` group max `9669443584` bytes) |
| Ramdisk Compression | GZIP only (`CONFIG_RD_GZIP=y`; LZMA/LZ4 prohibited) |
| Display / Backlight | `portrait_hdpi`, `RGBX_8888`, `/sys/class/leds/lcd-backlight/brightness` (max `4095`, default `2048`) |

## Scope (v1 Minimal Bring-up)

- Display bring-up and backlight control
- Touch input (built-in Eternals11 drivers + stock `recovery_dtbo.img`)
- ADB and ADB Sideload (`musb-hdrc` ConfigFS; MTP disabled per `device_meta.txt`)
- Dynamic partitions (`system` EROFS/EXT4, `vendor`, `product`, `odm`, `oem`, `preload`)
- MicroSD (`vfat`/`exfat`) and USB-OTG mounting
- Vendor FBE decryption blobs are intentionally omitted in v1

## Prebuilt Kernel Artifacts

- `prebuilt/Image.gz` (v1.5 compiled kernel image)
- `prebuilt/dtb/eternals_11.dtb` (v1.5 compiled device tree blob)
- `prebuilt/recovery_dtbo.img` (stock recovery DTBO overlay for display/touch/backlight)

## Local Build Instructions

```bash
repo init --depth=1 -u https://github.com/minimal-manifest-twrp/platform_manifest_twrp_aosp.git -b twrp-12.1
repo sync -c --no-clone-bundle --no-tags --optimized-fetch --prune --force-sync -j$(nproc --all)

# Place this repository at device/tcl/Eternals11/
export ALLOW_MISSING_DEPENDENCIES=true
source build/envsetup.sh
lunch twrp_Eternals11-eng
mka recoveryimage -j$(nproc --all)
```

Output image: `out/target/product/Eternals11/recovery.img` (must be `<= 67108864` bytes).

## Cloud Build (GitHub Actions)

`.github/workflows/build-twrp.yml` supports:

- Manual runs via `workflow_dispatch`
- Automatic builds and plain-text Releases on `v*` tag pushes
- Automatic runner disk cleanup (40 GB+ free space check), recovery size limit check (`<= 67108864` bytes), Boot Header v2 + GZIP ramdisk verification, and `SHA256SUMS.txt` generation

#
# Copyright (C) 2026 The Android Open Source Project
#
# SPDX-License-Identifier: Apache-2.0
#

DEVICE_PATH := device/tcl/Eternals11

# For building with minimal-manifest-twrp
ALLOW_MISSING_DEPENDENCIES := true
BUILD_BROKEN_DUP_RULES := true
BUILD_BROKEN_ELF_PREBUILT_PRODUCT_COPY_FILES := true
BUILD_BROKEN_MISSING_REQUIRED_MODULES := true

# Architecture (MT8788 / MT6771 platform)
TARGET_ARCH := arm64
TARGET_ARCH_VARIANT := armv8-a
TARGET_CPU_ABI := arm64-v8a
TARGET_CPU_ABI2 :=
TARGET_CPU_VARIANT := cortex-a53

TARGET_2ND_ARCH := arm
TARGET_2ND_ARCH_VARIANT := armv8-a
TARGET_2ND_CPU_ABI := armeabi-v7a
TARGET_2ND_CPU_ABI2 := armeabi
TARGET_2ND_CPU_VARIANT := cortex-a53

ENABLE_CPUSETS := true
ENABLE_SCHEDBOOST := true

# Bootloader / Platform
TARGET_BOOTLOADER_BOARD_NAME := eternals_11
TARGET_BOARD_PLATFORM := mt6771
TARGET_NO_BOOTLOADER := true

# Kernel & Boot Image Header v2 (strictly aligned with stock recovery header_info.txt)
BOARD_BOOT_HEADER_VERSION := 2
BOARD_KERNEL_BASE := 0x00000000
BOARD_KERNEL_PAGESIZE := 2048
BOARD_KERNEL_OFFSET := 0x40080000
BOARD_RAMDISK_OFFSET := 0x55000000
BOARD_SECOND_OFFSET := 0x00000000
BOARD_KERNEL_TAGS_OFFSET := 0x54000000
BOARD_DTB_OFFSET := 0x54000000

BOARD_KERNEL_CMDLINE := bootopt=64S3,32N2,64N2 JRD_VERSION_MARK_RJYIY0Y0DM00

BOARD_KERNEL_IMAGE_NAME := Image.gz
TARGET_PREBUILT_KERNEL := $(DEVICE_PATH)/prebuilt/Image.gz

BOARD_INCLUDE_DTB_IN_BOOTIMG := true
BOARD_PREBUILT_DTBIMAGE_DIR := $(DEVICE_PATH)/prebuilt/dtb

BOARD_PREBUILT_DTBOIMAGE := $(DEVICE_PATH)/prebuilt/recovery_dtbo.img
BOARD_INCLUDE_RECOVERY_DTBO := true

BOARD_MKBOOTIMG_ARGS += --kernel_offset $(BOARD_KERNEL_OFFSET)
BOARD_MKBOOTIMG_ARGS += --ramdisk_offset $(BOARD_RAMDISK_OFFSET)
BOARD_MKBOOTIMG_ARGS += --second_offset $(BOARD_SECOND_OFFSET)
BOARD_MKBOOTIMG_ARGS += --tags_offset $(BOARD_KERNEL_TAGS_OFFSET)
BOARD_MKBOOTIMG_ARGS += --dtb_offset $(BOARD_DTB_OFFSET)
BOARD_MKBOOTIMG_ARGS += --header_version $(BOARD_BOOT_HEADER_VERSION)

# OS Version / Security Patch alignment for Keymaster 4.1 (verified from /system & /vendor build.prop)
# Current system GSI: Android 16 (2026-05-01); stock vendor: Android 12 (2024-07-05)
PLATFORM_VERSION := 16.0.0
PLATFORM_VERSION_LAST_STABLE := $(PLATFORM_VERSION)
PLATFORM_SECURITY_PATCH := 2026-05-01
VENDOR_SECURITY_PATCH := 2024-07-05
BOOT_SECURITY_PATCH := $(PLATFORM_SECURITY_PATCH)

# Ramdisk Compression Iron Rule:
# Kernel v1.5 enables ONLY CONFIG_RD_GZIP=y (LZMA and LZ4 are disabled).
# Keep default GZIP ramdisk compression; NEVER enable BOARD_RAMDISK_USE_LZMA or BOARD_RAMDISK_USE_LZ4.

# Partitions (exact byte sizes from device_meta.txt)
BOARD_FLASH_BLOCK_SIZE := 131072
BOARD_BOOTIMAGE_PARTITION_SIZE := 67108864
BOARD_RECOVERYIMAGE_PARTITION_SIZE := 67108864
BOARD_USES_RECOVERY_AS_BOOT := false

# AVB 2.0 (Recovery 64 MiB Hash Footer; required by MediaTek LK to avoid lk_crash #2)
# References AOSP's non-sensitive test key path; CI pre-build verifies/generates an ephemeral
# RSA-2048 signing key in the build workspace if absent. Never commit private keys to this repo.
BOARD_AVB_ENABLE := true
BOARD_AVB_RECOVERY_KEY_PATH := external/avb/test/data/testkey_rsa2048.pem
BOARD_AVB_RECOVERY_ALGORITHM := SHA256_RSA2048
BOARD_AVB_RECOVERY_ROLLBACK_INDEX := 0
BOARD_AVB_RECOVERY_ROLLBACK_INDEX_LOCATION := 1

# Dynamic Partitions (exact values from device_meta.txt lpdump)
BOARD_SUPER_PARTITION_SIZE := 9671540736
BOARD_SUPER_PARTITION_GROUPS := main
BOARD_MAIN_SIZE := 9669443584
BOARD_MAIN_PARTITION_LIST := system vendor product odm

# Filesystems
BOARD_HAS_LARGE_FILESYSTEM := true
BOARD_BUILD_SYSTEM_ROOT_IMAGE := false
BOARD_USES_METADATA_PARTITION := true
BOARD_SYSTEMIMAGE_FILE_SYSTEM_TYPE := ext4
BOARD_VENDORIMAGE_FILE_SYSTEM_TYPE := ext4
BOARD_USERDATAIMAGE_FILE_SYSTEM_TYPE := f2fs
TARGET_USERIMAGES_USE_EXT4 := true
TARGET_USERIMAGES_USE_F2FS := true
TARGET_COPY_OUT_VENDOR := vendor

# Crypto / FBE Metadata Decryption (v2: zero vendor blobs; dynamically mounts /vendor)
TW_INCLUDE_CRYPTO := true
TW_INCLUDE_CRYPTO_FBE := true
TW_INCLUDE_FBE_METADATA_DECRYPT := true
TW_USE_FSCRYPT_POLICY := 2

# AOSP system libs required by dynamically-invoked /vendor/bin/hw/vendor.trustonic.tee@1.1-service
# (libgatekeeper.so is already included automatically by TW_INCLUDE_CRYPTO_FBE := true)
TARGET_RECOVERY_DEVICE_MODULES += \
    libhidlmemory \
    android.hidl.memory@1.0 \
    android.hidl.memory.token@1.0

TW_RECOVERY_ADDITIONAL_RELINK_LIBRARY_FILES += \
    $(TARGET_OUT_SHARED_LIBRARIES)/libhidlmemory.so \
    $(TARGET_OUT_SHARED_LIBRARIES)/android.hidl.memory@1.0.so \
    $(TARGET_OUT_SHARED_LIBRARIES)/android.hidl.memory.token@1.0.so

# Recovery / Properties
TARGET_RECOVERY_FSTAB := $(DEVICE_PATH)/recovery/root/system/etc/recovery.fstab
TARGET_RECOVERY_PIXEL_FORMAT := RGBX_8888
TARGET_SYSTEM_PROP += $(DEVICE_PATH)/system.prop

# TWRP Display, Backlight & Minimal Bring-up Configuration
TW_THEME := portrait_hdpi
TW_BRIGHTNESS_PATH := "/sys/class/leds/lcd-backlight/brightness"
TW_MAX_BRIGHTNESS := 4095
TW_DEFAULT_BRIGHTNESS := 2048

# MTP: device_meta.txt reports no CONFIG_USB_*MTP kernel Kconfig (only CONFIG_MTPROF=y).
# Disable MTP for clean v1 minimal bring-up (focus on display, touch, ADB/Sideload, dynamic partitions, SD/OTG).
TW_HAS_MTP := false
# TW_EXCLUDE_MTP := true

# Slimming & conflict-avoidance flags (keep GZIP ramdisk strictly < 16 MiB below 0x56000000 LK)
TW_EXCLUDE_APEX := true
TW_USE_TOOLBOX := true
TW_EXCLUDE_TWRPAPP := true
TW_EXCLUDE_NANO := true
TW_EXCLUDE_BASH := true
TW_EXCLUDE_LIBXML2 := true
TW_EXCLUDE_TZDATA := true
TW_EXCLUDE_ZIP := true
TW_EXCLUDE_LPDUMP := true
TW_EXCLUDE_LPTOOLS := true
TW_NO_EXFAT_FUSE := true
TW_EXTRA_LANGUAGES := false
TW_DEFAULT_LANGUAGE := zh_TW
TW_EXCLUDE_DEFAULT_USB_INIT := true
TW_INCLUDE_RESETPROP := true
TW_INCLUDE_LIBRESETPROP := true
TWRP_INCLUDE_LOGCAT := true
TARGET_USES_LOGD := true
TW_NO_HAPTICS := true

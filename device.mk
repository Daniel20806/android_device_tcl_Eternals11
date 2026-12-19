#
# Copyright (C) 2026 The Android Open Source Project
#
# SPDX-License-Identifier: Apache-2.0
#

LOCAL_PATH := device/tcl/Eternals11

# Shipping API level (Android 12 / stock ro.product.first_api_level=31)
PRODUCT_SHIPPING_API_LEVEL := 31

# Dynamic Partitions (non-A/B super partition)
PRODUCT_USE_DYNAMIC_PARTITIONS := true
PRODUCT_BUILD_SUPER_PARTITION := false

# Recovery init scripts (MediaTek mtu3 usb0 ConfigFS, preloader symlinks, v2 dynamic /vendor decrypt)
# Paired with TW_EXCLUDE_DEFAULT_USB_INIT := true in BoardConfig.mk
PRODUCT_COPY_FILES += \
    $(LOCAL_PATH)/recovery/root/init.recovery.mt6771.rc:$(TARGET_COPY_OUT_RECOVERY)/root/init.recovery.mt6771.rc \
    $(LOCAL_PATH)/recovery/root/init.recovery.mt8788.rc:$(TARGET_COPY_OUT_RECOVERY)/root/init.recovery.mt8788.rc \
    $(LOCAL_PATH)/recovery/root/init.recovery.usb.rc:$(TARGET_COPY_OUT_RECOVERY)/root/init.recovery.usb.rc \
    $(LOCAL_PATH)/recovery/root/init.recovery.decrypt.rc:$(TARGET_COPY_OUT_RECOVERY)/root/init.recovery.decrypt.rc \
    $(LOCAL_PATH)/recovery/root/system/bin/prep_vendor_decrypt.sh:$(TARGET_COPY_OUT_RECOVERY)/root/system/bin/prep_vendor_decrypt.sh \
    $(LOCAL_PATH)/recovery/root/system/etc/vintf/manifest.xml:$(TARGET_COPY_OUT_RECOVERY)/root/system/etc/vintf/manifest.xml

# Traditional Chinese (zh_TW only) TrueType subset font & language
PRODUCT_COPY_FILES += \
    $(LOCAL_PATH)/recovery/root/twres/languages/zh_TW.xml:$(TARGET_COPY_OUT_RECOVERY)/root/twres/languages/zh_TW.xml \
    $(LOCAL_PATH)/recovery/root/twres/fonts/zh_TW_subset.ttf:$(TARGET_COPY_OUT_RECOVERY)/root/twres/fonts/zh_TW_subset.ttf

#
# Copyright (C) 2026 The Android Open Source Project
#
# SPDX-License-Identifier: Apache-2.0
#

# Inherit from those products. Most specific first.
$(call inherit-product, $(SRC_TARGET_DIR)/product/core_64_bit.mk)
$(call inherit-product, $(SRC_TARGET_DIR)/product/base.mk)

# Inherit some common TWRP stuff.
$(call inherit-product, vendor/twrp/config/common.mk)

# Inherit from Eternals11 device configuration.
$(call inherit-product, device/tcl/Eternals11/device.mk)

PRODUCT_DEVICE := Eternals11
PRODUCT_NAME := twrp_Eternals11
PRODUCT_BRAND := TCL
PRODUCT_MODEL := NXTPAPER 11
PRODUCT_MANUFACTURER := TCL

PRODUCT_GMS_CLIENTID_BASE := android-tcl

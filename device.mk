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

#!/system/bin/sh
# Dynamic /vendor, /odm & /mnt/vendor/persist mount/cleanup helper for Trustonic decryption

LOG_TAG="prep_vendor_decrypt"
log_msg() {
    echo "[$LOG_TAG] $*" > /dev/kmsg 2>/dev/null || true
}

ensure_vendor_pinned() {
    k=0
    while [ "$k" -lt 30 ]; do
        if ! grep -q ' /vendor ' /proc/mounts 2>/dev/null; then
            mount -t ext4 -o ro /dev/block/mapper/vendor /vendor 2>/dev/null \
                || mount -t erofs -o ro /dev/block/mapper/vendor /vendor 2>/dev/null \
                || mount -o ro /dev/block/mapper/vendor /vendor 2>/dev/null || true
        fi
        if grep -q ' /vendor ' /proc/mounts 2>/dev/null && cd /vendor 2>/dev/null && [ -x /vendor/bin/mcDriverDaemon ]; then
            return 0
        fi
        sleep 0.1
        k=$((k + 1))
    done
    return 1
}

ensure_odm_pinned() {
    # Eliminate ramdisk /odm/etc -> /vendor/odm/etc ELOOP trap whenever /odm is not mounted
    if ! grep -q ' /odm ' /proc/mounts 2>/dev/null; then
        rm -rf /odm 2>/dev/null || true
        mkdir -p /odm
        if [ -e /dev/block/mapper/odm ]; then
            mount -t ext4 -o ro /dev/block/mapper/odm /odm 2>/dev/null \
                || mount -t erofs -o ro /dev/block/mapper/odm /odm 2>/dev/null \
                || mount -o ro /dev/block/mapper/odm /odm 2>/dev/null || true
        fi
    fi
    # Pin /odm via open fd 9 so TWRP cannot unmount it while HALs parse VINTF
    if grep -q ' /odm ' /proc/mounts 2>/dev/null; then
        exec 9< /odm 2>/dev/null || true
        return 0
    fi
    return 1
}

wait_svc_running() {
    svc="$1"
    max_ticks="$2"
    t=0
    while [ "$t" -lt "$max_ticks" ]; do
        if [ "$(getprop "init.svc.${svc}")" = "running" ]; then
            return 0
        fi
        sleep 0.2
        t=$((t + 1))
    done
    return 1
}

do_prep() {
    if [ "$(getprop vendor.twrp.decrypt.prep)" = "1" ]; then
        exit 0
    fi

    # Wait up to 20s for /dev/block/mapper/vendor
    i=0
    while [ ! -e /dev/block/mapper/vendor ] && [ "$i" -lt 200 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    if [ ! -e /dev/block/mapper/vendor ]; then
        log_msg "ERROR: /dev/block/mapper/vendor did not appear within 20s"
        exit 1
    fi

    # Also wait up to 5s for /dev/block/mapper/odm so VINTF never hits ELOOP
    j=0
    while [ ! -e /dev/block/mapper/odm ] && [ "$j" -lt 50 ]; do
        sleep 0.1
        j=$((j + 1))
    done

    mkdir -p /vendor /mnt/vendor/persist /data/vendor/mcRegistry

    if ! ensure_vendor_pinned; then
        log_msg "ERROR: failed to mount and pin /vendor"
        exit 1
    fi
    ensure_odm_pinned || log_msg "WARN: /odm not mounted (rootfs /odm cleaned to avoid ELOOP)"

    # Mount /mnt/vendor/persist (holds Trustonic mcRegistry SFS Store_1.tf & backup)
    if [ -e /dev/block/by-name/persist ] && ! grep -q ' /mnt/vendor/persist ' /proc/mounts 2>/dev/null; then
        mount -t ext4 -o noatime,nosuid,nodev /dev/block/by-name/persist /mnt/vendor/persist 2>/dev/null \
            || mount -t ext4 -o ro /dev/block/by-name/persist /mnt/vendor/persist 2>/dev/null || true
    fi

    [ -e /dev/mobicore ] && chmod 0660 /dev/mobicore
    [ -e /dev/mobicore-user ] && chmod 0666 /dev/mobicore-user
    if [ -e /mnt/vendor/persist/backup/00000000.authtokcont ] && [ ! -e /data/vendor/mcRegistry/00000000.authtokcont ]; then
        ln -sf /mnt/vendor/persist/backup/00000000.authtokcont /data/vendor/mcRegistry/00000000.authtokcont
    fi

    # Write ld.config via printf (no here-doc, safe under Recovery mksh without /data)
    printf '%s\n' \
        'dir.recovery = /system/bin' \
        'dir.vendor = /vendor/bin' \
        '' \
        '[recovery]' \
        'namespace.default.isolated = false' \
        'namespace.default.search.paths = /system/${LIB}:/vendor/${LIB}:/vendor/${LIB}/hw' \
        'namespace.default.asan.search.paths = /data/asan/system/${LIB}:/system/${LIB}:/vendor/${LIB}:/vendor/${LIB}/hw' \
        '' \
        '[vendor]' \
        'namespace.default.isolated = false' \
        'namespace.default.search.paths = /vendor/${LIB}:/vendor/${LIB}/hw:/system/${LIB}' \
        'namespace.default.asan.search.paths = /data/asan/vendor/${LIB}:/vendor/${LIB}:/vendor/${LIB}/hw:/system/${LIB}' \
        > /tmp/ld.config.decrypt.txt
    chmod 0444 /tmp/ld.config.decrypt.txt

    if [ -f /linkerconfig/ld.config.txt ]; then
        mount --bind /tmp/ld.config.decrypt.txt /linkerconfig/ld.config.txt 2>/dev/null \
            || (chmod 0644 /linkerconfig/ld.config.txt && cp /tmp/ld.config.decrypt.txt /linkerconfig/ld.config.txt && chmod 0444 /linkerconfig/ld.config.txt) || true
    else
        mkdir -p /linkerconfig
        cp /tmp/ld.config.decrypt.txt /linkerconfig/ld.config.txt
        chmod 0444 /linkerconfig/ld.config.txt
    fi
    if [ -f /system/etc/ld.config.txt ]; then
        mount --bind /tmp/ld.config.decrypt.txt /system/etc/ld.config.txt 2>/dev/null || true
    fi

    if [ -x /system/bin/resetprop ] && [ -f /vendor/build.prop ]; then
        V_PATCH=$(grep '^ro.vendor.build.security_patch=' /vendor/build.prop | head -n 1 | cut -d= -f2)
        [ -n "$V_PATCH" ] && /system/bin/resetprop ro.vendor.build.security_patch "$V_PATCH"
        /system/bin/resetprop ro.hardware.gatekeeper trustonic
        /system/bin/resetprop ro.hardware.kmsetkey trustonic
    fi

    setprop vendor.twrp.decrypt.prep 1

    # Staged HAL startup with liveness verification & automatic retry (up to 3 attempts)
    attempt=1
    while [ "$attempt" -le 3 ]; do
        ensure_vendor_pinned || true
        ensure_odm_pinned || true

        setprop vendor.twrp.decrypt.stage 0
        sleep 0.3
        setprop vendor.twrp.decrypt.stage 1
        sleep 1
        wait_svc_running hwservicemanager 25 || true

        ensure_vendor_pinned || true
        setprop vendor.twrp.decrypt.stage 2
        wait_svc_running mobicore 25 || true
        sleep 2

        ensure_vendor_pinned || true
        ensure_odm_pinned || true
        setprop vendor.twrp.decrypt.stage 3
        wait_svc_running vendor.keymaster-4-1-trustonic 25 || true
        sleep 1

        setprop vendor.twrp.decrypt.stage 4
        wait_svc_running keystore2 25 || true
        sleep 1

        KM_ST=$(getprop init.svc.vendor.keymaster-4-1-trustonic)
        KS_ST=$(getprop init.svc.keystore2)
        if [ "$KM_ST" = "running" ] && [ "$KS_ST" = "running" ]; then
            log_msg "Staged HAL chain verified running on attempt ${attempt}"
            break
        fi
        log_msg "Attempt ${attempt} unstable (keymaster=${KM_ST}, keystore2=${KS_ST}); retrying..."
        attempt=$((attempt + 1))
    done

    # Keep /vendor & /odm pinned until TWRP completes decryption (max 45s)
    w=0
    while [ "$w" -lt 90 ]; do
        [ "$(getprop twrp.decrypt.done)" = "true" ] && break
        sleep 0.5
        w=$((w + 1))
    done

    cd /
    exec 9<&- 2>/dev/null || true
}

do_cleanup() {
    cd /
    log_msg "Decryption done; releasing /mnt/vendor/persist, /odm and /vendor"
    sleep 0.5
    if grep -q ' /mnt/vendor/persist ' /proc/mounts 2>/dev/null; then
        umount /mnt/vendor/persist 2>/dev/null || umount -l /mnt/vendor/persist 2>/dev/null || true
    fi
    if grep -q ' /odm ' /proc/mounts 2>/dev/null; then
        umount /odm 2>/dev/null || umount -l /odm 2>/dev/null || true
    fi
    if grep -q ' /vendor ' /proc/mounts 2>/dev/null; then
        umount /vendor 2>/dev/null || umount -l /vendor 2>/dev/null || true
    fi
    setprop vendor.twrp.decrypt.stage 0
    setprop vendor.twrp.decrypt.prep 0
}

case "$1" in
    prep)    do_prep ;;
    cleanup) do_cleanup ;;
    *)       exit 1 ;;
esac

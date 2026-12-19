#!/system/bin/sh
# Dynamic /vendor, /odm & /mnt/vendor/persist mount/cleanup helper for v2 Trustonic decryption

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
        # Pin /vendor via CWD so TWRP's post-scan umount("/vendor") gets EBUSY
        if grep -q ' /vendor ' /proc/mounts 2>/dev/null && cd /vendor 2>/dev/null && [ -x /vendor/bin/mcDriverDaemon ]; then
            return 0
        fi
        sleep 0.1
        k=$((k + 1))
    done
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

    mkdir -p /vendor /mnt/vendor/persist /data/vendor/mcRegistry

    if ! ensure_vendor_pinned; then
        log_msg "ERROR: failed to mount and pin /vendor"
        exit 1
    fi

    # Break /odm <-> /vendor/odm symlink loop (ELOOP) and mount /odm read-only
    if [ -L /odm ]; then
        rm -f /odm
    fi
    mkdir -p /odm
    if [ -e /dev/block/mapper/odm ] && ! grep -q ' /odm ' /proc/mounts 2>/dev/null; then
        mount -t ext4 -o ro /dev/block/mapper/odm /odm 2>/dev/null \
            || mount -t erofs -o ro /dev/block/mapper/odm /odm 2>/dev/null \
            || mount -o ro /dev/block/mapper/odm /odm 2>/dev/null || true
    fi

    # Mount /mnt/vendor/persist (holds Trustonic mcRegistry SFS Store_1.tf & backup)
    if [ -e /dev/block/by-name/persist ] && ! grep -q ' /mnt/vendor/persist ' /proc/mounts 2>/dev/null; then
        mount -t ext4 -o noatime,nosuid,nodev /dev/block/by-name/persist /mnt/vendor/persist 2>/dev/null \
            || mount -t ext4 -o ro /dev/block/by-name/persist /mnt/vendor/persist 2>/dev/null || true
    fi

    # Trustonic MobiCore device nodes & auth token symlink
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

    # Align vendor security patch & Trustonic HAL routing props
    if [ -x /system/bin/resetprop ] && [ -f /vendor/build.prop ]; then
        V_PATCH=$(grep '^ro.vendor.build.security_patch=' /vendor/build.prop | head -n 1 | cut -d= -f2)
        [ -n "$V_PATCH" ] && /system/bin/resetprop ro.vendor.build.security_patch "$V_PATCH"
        /system/bin/resetprop ro.hardware.gatekeeper trustonic
        /system/bin/resetprop ro.hardware.kmsetkey trustonic
    fi

    setprop vendor.twrp.decrypt.prep 1

    # Stage 1: restart hwservicemanager & vndservicemanager with VINTF manifests visible
    setprop vendor.twrp.decrypt.stage 1
    sleep 1
    wait_svc_running hwservicemanager 20 || true

    # Stage 2: start Trustonic mcDriverDaemon (keep /vendor pinned)
    ensure_vendor_pinned || true
    setprop vendor.twrp.decrypt.stage 2
    wait_svc_running mobicore 25 || true
    sleep 1

    # Stage 3: start Keymaster 4.1 & Gatekeeper 1.0 (they now hold /vendor busy too)
    ensure_vendor_pinned || true
    setprop vendor.twrp.decrypt.stage 3
    wait_svc_running vendor.keymaster-4-1-trustonic 25 || true
    sleep 1

    # Stage 4: start keystore2 & release crypto.ready=1
    setprop vendor.twrp.decrypt.stage 4
    sleep 1

    log_msg "Staged Trustonic/Keymaster/Keystore2 chain ready"
    cd /
}

do_cleanup() {
    cd /
    log_msg "Decryption done; releasing /mnt/vendor/persist, /odm and /vendor"
    sleep 1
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

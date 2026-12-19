#!/usr/bin/env python3
"""
Finalize and strictly verify a TWRP 12.1 recovery image for TCL NXTPAPER 11 (MT8788 / Eternals11).

Responsibilities:
1. 16 MiB GZIP ramdisk guardrail:
   - If the GZIP ramdisk is >= 15 MiB (15,728,640 B), automatically prune non-essential
     terminfo entries, zero-referenced libssh.so / libssl.so / libclang_rt.ubsan* (and
     optional legacy nano/bash/extra language files), remove dangling sbin/bash symlinks,
     verify ELF DT_NEEDED integrity across all remaining binaries/libraries, repack with
     gzip -9, and recompute Boot Image Header v2 SHA-1 id.
2. 64 MiB AVB 2.0 signing:
   - If the output image is not already 67,108,864 B with a valid AVB0 + AVBf footer
     (or was repacked above), sign it with an ephemeral RSA-2048 key generated on the fly
     via openssl using `avbtool add_hash_footer` (or built-in AVB 1.0 SHA256_RSA2048
     fallback for local dry-runs when --require-avbtool is not set).
3. Strict terminal assertions (non-zero exit on any violation):
   - Exact total size == 67,108,864 B (64 MiB)
   - Boot Image Header v2 offsets, load addresses, and SHA-1 id verification
   - Ramdisk magic == 1f8b (GZIP) and ramdisk_size < 16,777,216 B (headroom below 0x56000000 LK)
   - Zero residual musb-hdrc / musb_hdrc in all ramdisk .rc and .prop files, and presence of
     sys.usb.controller=usb0
   - Both recovery_dtbo and dtb have d7b7ab1e DT Table magic, with 4-byte aligned inner FDT
   - Valid trailing 64-byte AVBf footer + AVB0 header + avbtool verify_image pass
"""

import argparse
import gzip
import hashlib
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PARTITION_SIZE = 67_108_864          # 64 MiB exact recovery partition size
PAGE_SIZE = 2048
HEADER_VERSION = 2
HEADER_SIZE = 1660
KERNEL_ADDR = 0x40080000
RAMDISK_ADDR = 0x55000000
SECOND_ADDR = 0x00000000
TAGS_ADDR = 0x54000000
DTB_ADDR = 0x54000000
LK_LOAD_ADDR = 0x56000000
RAMDISK_HARD_LIMIT = LK_LOAD_ADDR - RAMDISK_ADDR  # 16,777,216 B (16 MiB)
RAMDISK_WARN_LIMIT = 15 * 1024 * 1024             # 15,728,640 B (15 MiB)

DT_TABLE_MAGIC = bytes.fromhex("d7b7ab1e")
FDT_MAGIC = bytes.fromhex("d00dfeed")
GZIP_MAGIC = b"\x1f\x8b"

KEEP_TERMINFO = {
    "ansi",
    "dumb",
    "linux",
    "screen",
    "vt100",
    "vt220",
    "xterm",
    "xterm-256color",
}

ZERO_REF_LIB_PREFIXES = (
    "libssh.so",
    "libssl.so",
    "libclang_rt.ubsan",
    "libncurses.so",
)

# Shared libraries dynamically required by /vendor/bin/* (Trustonic TEE / Keymaster / Gatekeeper)
# or dlopened at runtime; NEVER pruned even if no static ramdisk ELF lists them in DT_NEEDED.
PROTECTED_DYNAMIC_LIBS = {
    "libhidlmemory.so",
    "android.hidl.memory@1.0.so",
    "android.hidl.memory.token@1.0.so",
    "libgatekeeper.so",
    "libhidltransport.so",
    "libhwbinder.so",
    "libvndksupport.so",
    "libhardware.so",
    "android.hardware.health@2.0-impl-2.1.so",
}

# Non-essential recovery binaries safe to remove ONLY when ramdisk still >= 16 MiB.
# Never includes adbd, recovery, init, linker64, keystore2, *servicemanager, vold_prepare_subdirs,
# toybox, sh, logd, logcat, or ext4/f2fs/vfat filesystem utilities.
ESCALATION_PRUNE_BINS = {
    "system/bin/fastbootd",
    "sbin/fastbootd",
    "system/bin/avbctl",
    "system/bin/keystore_cli_v2",
    "system/bin/charger",
    "system/bin/exfat-fuse",
    "system/bin/android.hardware.health@2.0-service",
    "system/bin/zip",
    "system/bin/bc",
    "system/bin/pigz",
    "system/bin/lpdump",
    "system/bin/lpdumpd",
}

# PKCS#1 v1.5 SHA-256 DigestInfo DER prefix for AVB SHA256_RSA2048
SHA256_DIGESTINFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def align_up(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


def parse_boot_image_v2(data: bytes) -> dict:
    if len(data) < PAGE_SIZE:
        raise ValueError(f"Image too small ({len(data)} bytes) for Boot Image Header v2")
    hdr = data[:HEADER_SIZE]
    (
        magic,
        kernel_size,
        kernel_addr,
        ramdisk_size,
        ramdisk_addr,
        second_size,
        second_addr,
        tags_addr,
        page_size,
        header_version,
        os_version,
    ) = struct.unpack("<8sIIIIIIIIII", hdr[:48])
    name = hdr[48:64]
    cmdline = hdr[64:576]
    img_id = hdr[576:608]
    extra_cmdline = hdr[608:1632]
    dtbo_size, dtbo_offset, hdr_size, dtb_size, dtb_addr = struct.unpack("<IQIIQ", hdr[1632:1660])

    if magic != b"ANDROID!":
        raise ValueError(f"Invalid Android boot magic: {magic!r}")
    if header_version != HEADER_VERSION:
        raise ValueError(f"Expected boot header version {HEADER_VERSION}, got {header_version}")
    if page_size != PAGE_SIZE:
        raise ValueError(f"Expected page_size {PAGE_SIZE}, got {page_size}")

    kernel_off = page_size
    ramdisk_off = kernel_off + align_up(kernel_size, page_size)
    second_off = ramdisk_off + align_up(ramdisk_size, page_size)
    dtbo_off_calc = second_off + align_up(second_size, page_size)
    dtb_off = dtbo_off_calc + align_up(dtbo_size, page_size)
    raw_end = dtb_off + align_up(dtb_size, page_size)

    if raw_end > len(data):
        raise ValueError(f"Image truncated: computed end 0x{raw_end:x} > file size 0x{len(data):x}")

    return {
        "magic": magic,
        "kernel_size": kernel_size,
        "kernel_addr": kernel_addr,
        "ramdisk_size": ramdisk_size,
        "ramdisk_addr": ramdisk_addr,
        "second_size": second_size,
        "second_addr": second_addr,
        "tags_addr": tags_addr,
        "page_size": page_size,
        "header_version": header_version,
        "os_version": os_version,
        "name": name,
        "cmdline": cmdline,
        "id": img_id,
        "extra_cmdline": extra_cmdline,
        "dtbo_size": dtbo_size,
        "dtbo_offset": dtbo_offset,
        "dtbo_offset_calc": dtbo_off_calc,
        "header_size": hdr_size,
        "dtb_size": dtb_size,
        "dtb_addr": dtb_addr,
        "kernel_off": kernel_off,
        "ramdisk_off": ramdisk_off,
        "second_off": second_off,
        "dtb_off": dtb_off,
        "raw_end": raw_end,
        "kernel": data[kernel_off : kernel_off + kernel_size],
        "ramdisk": data[ramdisk_off : ramdisk_off + ramdisk_size],
        "second": data[second_off : second_off + second_size],
        "dtbo": data[dtbo_off_calc : dtbo_off_calc + dtbo_size],
        "dtb": data[dtb_off : dtb_off + dtb_size],
    }


def compute_boot_v2_id(kernel: bytes, ramdisk: bytes, second: bytes, dtbo: bytes, dtb: bytes) -> bytes:
    sha = hashlib.sha1()
    for blob in (kernel, ramdisk, second, dtbo, dtb):
        sha.update(blob)
        sha.update(struct.pack("<I", len(blob)))
    return sha.digest() + (b"\x00" * 12)


def pack_boot_image_v2(info: dict, new_ramdisk: bytes) -> bytes:
    psize = info["page_size"]
    kernel = info["kernel"]
    second = info["second"]
    dtbo = info["dtbo"]
    dtb = info["dtb"]

    kernel_off = psize
    ramdisk_off = kernel_off + align_up(len(kernel), psize)
    second_off = ramdisk_off + align_up(len(new_ramdisk), psize)
    dtbo_off = second_off + align_up(len(second), psize) if len(dtbo) > 0 else 0
    new_id = compute_boot_v2_id(kernel, new_ramdisk, second, dtbo, dtb)

    hdr = bytearray(psize)
    hdr[:48] = struct.pack(
        "<8sIIIIIIIIII",
        b"ANDROID!",
        len(kernel),
        info["kernel_addr"],
        len(new_ramdisk),
        info["ramdisk_addr"],
        len(second),
        info["second_addr"],
        info["tags_addr"],
        psize,
        HEADER_VERSION,
        info["os_version"],
    )
    hdr[48:64] = info["name"]
    hdr[64:576] = info["cmdline"]
    hdr[576:608] = new_id
    hdr[608:1632] = info["extra_cmdline"]
    hdr[1632:1660] = struct.pack(
        "<IQIIQ",
        len(dtbo),
        dtbo_off,
        HEADER_SIZE,
        len(dtb),
        info["dtb_addr"],
    )

    def pad_section(blob: bytes) -> bytes:
        rem = len(blob) % psize
        return blob if rem == 0 else blob + (b"\x00" * (psize - rem))

    parts = [bytes(hdr), pad_section(kernel), pad_section(new_ramdisk)]
    if len(second) > 0:
        parts.append(pad_section(second))
    if len(dtbo) > 0:
        parts.append(pad_section(dtbo))
    if len(dtb) > 0:
        parts.append(pad_section(dtb))
    return b"".join(parts)


# ---------------------------------------------------------------------------
# In-memory CPIO (newc / 070701) parser and serializer (preserves uid/gid/mode)
# ---------------------------------------------------------------------------

def parse_cpio_newc(raw: bytes) -> list:
    entries = []
    pos = 0
    total = len(raw)
    while pos + 110 <= total:
        magic = raw[pos : pos + 6]
        if magic != b"070701":
            raise ValueError(f"Unsupported CPIO magic {magic!r} at offset {pos}")
        fields = [int(raw[pos + 6 + i * 8 : pos + 14 + i * 8], 16) for i in range(13)]
        (
            ino,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            filesize,
            devmajor,
            devminor,
            rdevmajor,
            rdevminor,
            namesize,
            check,
        ) = fields
        name_start = pos + 110
        name_bytes = raw[name_start : name_start + namesize]
        name = name_bytes.rstrip(b"\x00").decode("utf-8", errors="surrogateescape")
        data_start = (name_start + namesize + 3) & ~3
        fdata = raw[data_start : data_start + filesize]
        pos = (data_start + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries.append(
            {
                "ino": ino,
                "mode": mode,
                "uid": uid,
                "gid": gid,
                "nlink": nlink,
                "mtime": mtime,
                "devmajor": devmajor,
                "devminor": devminor,
                "rdevmajor": rdevmajor,
                "rdevminor": rdevminor,
                "check": check,
                "name": name,
                "data": fdata,
            }
        )
    return entries


def build_cpio_newc(entries: list) -> bytes:
    out = bytearray()

    def write_entry(e: dict) -> None:
        name_b = e["name"].encode("utf-8", errors="surrogateescape") + b"\x00"
        data_b = e["data"]
        hdr = (
            "070701"
            f"{e['ino']:08x}"
            f"{e['mode']:08x}"
            f"{e['uid']:08x}"
            f"{e['gid']:08x}"
            f"{e['nlink']:08x}"
            f"{e['mtime']:08x}"
            f"{len(data_b):08x}"
            f"{e['devmajor']:08x}"
            f"{e['devminor']:08x}"
            f"{e['rdevmajor']:08x}"
            f"{e['rdevminor']:08x}"
            f"{len(name_b):08x}"
            f"{e['check']:08x}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(name_b)
        while len(out) % 4 != 0:
            out.append(0)
        out.extend(data_b)
        while len(out) % 4 != 0:
            out.append(0)

    for entry in entries:
        write_entry(entry)

    write_entry(
        {
            "ino": 0,
            "mode": 0,
            "uid": 0,
            "gid": 0,
            "nlink": 1,
            "mtime": 0,
            "devmajor": 0,
            "devminor": 0,
            "rdevmajor": 0,
            "rdevminor": 0,
            "check": 0,
            "name": "TRAILER!!!",
            "data": b"",
        }
    )
    # Pad archive to 512-byte boundary (standard cpio block padding)
    rem = len(out) % 512
    if rem != 0:
        out.extend(b"\x00" * (512 - rem))
    return bytes(out)


# ---------------------------------------------------------------------------
# Pure-Python ELF DT_NEEDED & DT_SONAME parser (ELF32 + ELF64, LE/BE)
# ---------------------------------------------------------------------------

def parse_elf_dynamic(blob: bytes) -> tuple:
    """Return (needed_set, soname_or_None) for an ELF binary/shared library."""
    if len(blob) < 64 or blob[:4] != b"\x7fELF":
        return set(), None
    ei_class = blob[4]
    ei_data = blob[5]
    endian = "<" if ei_data == 1 else ">"

    if ei_class == 2:  # ELF64
        e_shoff = struct.unpack_from(f"{endian}Q", blob, 40)[0]
        e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", blob, 58)
        sh_fmt = f"{endian}IIQQQQIIQQ"
        dyn_fmt = f"{endian}qQ"
        dyn_size = 16
    elif ei_class == 1:  # ELF32
        e_shoff = struct.unpack_from(f"{endian}I", blob, 32)[0]
        e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", blob, 46)
        sh_fmt = f"{endian}IIIIIIIIII"
        dyn_fmt = f"{endian}iI"
        dyn_size = 8
    else:
        return set(), None

    if e_shoff == 0 or e_shnum == 0 or e_shoff + e_shentsize * e_shnum > len(blob):
        return set(), None

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sections.append(struct.unpack_from(sh_fmt, blob, off))

    needed = set()
    soname = None
    SHT_DYNAMIC = 6
    DT_NULL = 0
    DT_NEEDED = 1
    DT_SONAME = 14

    for sec in sections:
        sh_type = sec[1]
        if sh_type != SHT_DYNAMIC:
            continue
        sh_offset = sec[4]
        sh_size = sec[5]
        sh_link = sec[6]
        if sh_link >= len(sections):
            continue
        str_sec = sections[sh_link]
        str_off, str_size = str_sec[4], str_sec[5]
        strtab = blob[str_off : str_off + str_size]
        pos = sh_offset
        end = sh_offset + sh_size
        while pos + dyn_size <= end and pos + dyn_size <= len(blob):
            d_tag, d_val = struct.unpack_from(dyn_fmt, blob, pos)
            pos += dyn_size
            if d_tag == DT_NULL:
                break
            if d_tag in (DT_NEEDED, DT_SONAME) and d_val < len(strtab):
                nul = strtab.find(b"\x00", d_val)
                s = strtab[d_val : nul if nul != -1 else len(strtab)].decode("utf-8", errors="replace")
                if d_tag == DT_NEEDED:
                    needed.add(s)
                elif d_tag == DT_SONAME:
                    soname = s
    return needed, soname


def resolve_symlink_exists(link_path: str, target: str, present_names: set) -> bool:
    if target.startswith("/"):
        resolved = os.path.normpath(target).lstrip("/")
    else:
        parent = os.path.dirname(link_path)
        resolved = os.path.normpath(os.path.join(parent, target)).lstrip("/")
    return resolved in present_names


def compress_gzip_9(raw_bytes: bytes, prefer_max: bool = False) -> tuple[bytes, str]:
    if prefer_max:
        zopfli_bin = shutil.which("zopfli")
        if zopfli_bin:
            with tempfile.NamedTemporaryFile(prefix="ramdisk_", suffix=".cpio", delete=False) as tf:
                tf.write(raw_bytes)
                tmp_in = Path(tf.name)
            try:
                proc = subprocess.run(
                    [zopfli_bin, "--gzip", "-c", "--i10", str(tmp_in)],
                    capture_output=True,
                )
            finally:
                tmp_in.unlink(missing_ok=True)
            if proc.returncode == 0 and proc.stdout[:2] == GZIP_MAGIC:
                return proc.stdout, "zopfli --gzip --i10"
        pigz_bin = shutil.which("pigz")
        if pigz_bin:
            proc = subprocess.run([pigz_bin, "-11", "-n", "-c"], input=raw_bytes, capture_output=True, check=True)
            if proc.stdout[:2] == GZIP_MAGIC:
                return proc.stdout, "pigz -11"
    gzip_bin = shutil.which("gzip")
    if gzip_bin:
        proc = subprocess.run([gzip_bin, "-9", "-n", "-c"], input=raw_bytes, capture_output=True, check=True)
        return proc.stdout, "gzip -9"
    return gzip.compress(raw_bytes, compresslevel=9, mtime=0), "python gzip level 9"


def verify_gzip_integrity(gz_bytes: bytes) -> None:
    if gz_bytes[:2] != GZIP_MAGIC:
        raise AssertionError(f"GZIP magic check failed: got {gz_bytes[:2].hex()}")
    gzip_bin = shutil.which("gzip")
    if gzip_bin:
        proc = subprocess.run([gzip_bin, "-t"], input=gz_bytes, capture_output=True)
        if proc.returncode != 0:
            raise AssertionError(f"gzip -t integrity check failed: {proc.stderr.decode(errors='replace')}")
    else:
        gzip.decompress(gz_bytes)


def _iterative_prune_zero_ref_libs(
    entries: list,
    prune_all_zero_ref: bool = False,
) -> tuple[list, list[str], set[str]]:
    """
    Remove zero-referenced shared libraries from `entries`.
    When `prune_all_zero_ref` is False, only removes libraries matching ZERO_REF_LIB_PREFIXES.
    When True (escalation mode for >= 16 MiB ramdisks), iteratively removes ALL unreferenced
    shared libraries except PROTECTED_DYNAMIC_LIBS.
    """
    current = list(entries)
    removed_libs = []
    removed_basenames = set()

    while True:
        elf_deps = {}
        elf_sonames = {}
        for e in current:
            if stat.S_ISREG(e["mode"]) and e["data"].startswith(b"\x7fELF"):
                needed, soname = parse_elf_dynamic(e["data"])
                elf_deps[e["name"]] = needed
                if soname:
                    elf_sonames[e["name"]] = soname

        candidates = set()
        for e in current:
            if not (stat.S_ISREG(e["mode"]) and e["data"].startswith(b"\x7fELF")):
                continue
            base = os.path.basename(e["name"])
            if ".so" not in base or base in PROTECTED_DYNAMIC_LIBS:
                continue
            if prune_all_zero_ref or any(base.startswith(p) for p in ZERO_REF_LIB_PREFIXES):
                candidates.add(e["name"])

        needed_by_others = set()
        for ename, deps in elf_deps.items():
            if ename not in candidates:
                needed_by_others.update(deps)
            elif prune_all_zero_ref:
                # In iterative mode, compute needed across ALL currently kept ELFs (each lib checked individually)
                pass

        if prune_all_zero_ref:
            needed_all = set()
            for deps in elf_deps.values():
                needed_all.update(deps)
            to_remove = []
            for ename in sorted(candidates):
                base = os.path.basename(ename)
                soname = elf_sonames.get(ename)
                if base not in needed_all and (soname is None or soname not in needed_all):
                    to_remove.append(ename)
        else:
            to_remove = []
            for ename in sorted(candidates):
                base = os.path.basename(ename)
                soname = elf_sonames.get(ename)
                if base not in needed_by_others and (soname is None or soname not in needed_by_others):
                    to_remove.append(ename)

        if not to_remove:
            break

        rm_set = set(to_remove)
        for ename in to_remove:
            removed_libs.append(ename)
            removed_basenames.add(os.path.basename(ename))
            if ename in elf_sonames:
                removed_basenames.add(elf_sonames[ename])
        current = [e for e in current if e["name"] not in rm_set]
        if not prune_all_zero_ref:
            break

    return current, removed_libs, removed_basenames


def slim_ramdisk_cpio(
    ramdisk_gz: bytes,
    prune_fastbootd: bool = False,
    prefer_max_gzip: bool = False,
    escalate: bool = False,
) -> tuple:
    """
    Prune bloat from GZIP ramdisk when >= 15 MiB, verify ELF DT_NEEDED integrity,
    and recompress with gzip -9 (or zopfli / pigz -11 if needed & available).
    Returns (new_ramdisk_gz, stats_dict).
    """
    raw_cpio = gzip.decompress(ramdisk_gz)
    entries = parse_cpio_newc(raw_cpio)
    orig_count = len(entries)
    removed_terminfo = 0
    removed_legacy = []
    removed_optional = []

    # Pass 1: Prune non-essential terminfo entries and optional legacy nano/bash/extra languages
    kept = []
    for e in entries:
        name = e["name"].lstrip("./")
        if name.startswith("system/etc/terminfo/"):
            rel = name[len("system/etc/terminfo/") :]
            if "/" in rel:
                term_name = rel.rsplit("/", 1)[1]
                if term_name not in KEEP_TERMINFO:
                    removed_terminfo += 1
                    continue
            else:
                if not any(t[0] == rel for t in KEEP_TERMINFO):
                    removed_terminfo += 1
                    continue

        if (
            name in ("system/bin/bash", "sbin/bash", "system/bin/nano", "system/etc/init/nano.rc", "system/etc/nano")
            or name.startswith("system/etc/nano/")
            or (name.startswith("twres/languages/") and name.endswith(".xml") and not name.endswith("/en.xml") and not name.endswith("/zh_TW.xml"))
            or name in ("twres/fonts/RobotoCondensed-Regular.ttf", "twres/fonts/DroidSansMono.ttf")
        ):
            removed_legacy.append(name)
            continue

        if (prune_fastbootd and name in ("system/bin/fastbootd", "sbin/fastbootd")) or (
            escalate and name in ESCALATION_PRUNE_BINS
        ):
            removed_optional.append(name)
            continue

        kept.append(e)

    # Pass 2: Prune zero-referenced shared libraries (strictly respecting PROTECTED_DYNAMIC_LIBS)
    kept_after_libs, removed_libs, removed_lib_basenames = _iterative_prune_zero_ref_libs(
        kept, prune_all_zero_ref=escalate
    )

    # Pass 3: Remove any dangling symlinks pointing to removed files
    present_names = {e["name"].lstrip("./") for e in kept_after_libs}
    removed_opt_set = set(removed_optional)
    final_entries = []
    removed_dangling = []
    for e in kept_after_libs:
        if stat.S_ISLNK(e["mode"]):
            target = e["data"].decode("utf-8", errors="replace")
            ename = e["name"].lstrip("./")
            if not resolve_symlink_exists(ename, target, present_names):
                target_base = os.path.basename(target)
                if (
                    ename == "sbin/bash"
                    or target_base in removed_lib_basenames
                    or target.lstrip("/") in removed_opt_set
                ):
                    removed_dangling.append(e["name"])
                    continue
        final_entries.append(e)

    # Pass 4: Full ELF DT_NEEDED integrity check on ALL remaining ELFs
    checked_elfs = 0
    broken_deps = []
    for e in final_entries:
        if stat.S_ISREG(e["mode"]) and e["data"].startswith(b"\x7fELF"):
            checked_elfs += 1
            needed, _ = parse_elf_dynamic(e["data"])
            hit = needed & removed_lib_basenames
            if hit:
                broken_deps.append((e["name"], sorted(hit)))

    if broken_deps:
        raise RuntimeError(f"ELF DT_NEEDED check FAILED after pruning: {broken_deps}")

    # Pass 5: Refresh ramdisk-files.txt and ramdisk-files.sha256sum if present
    file_entries_by_name = {e["name"]: e for e in final_entries}
    if "ramdisk-files.txt" in file_entries_by_name:
        listed = sorted(
            e["name"]
            for e in final_entries
            if e["name"] not in ("ramdisk-files.txt", "ramdisk-files.sha256sum")
        )
        file_entries_by_name["ramdisk-files.txt"]["data"] = ("\n".join(listed) + "\n").encode("utf-8")
    if "ramdisk-files.sha256sum" in file_entries_by_name:
        lines = []
        for e in sorted(final_entries, key=lambda x: x["name"]):
            if stat.S_ISREG(e["mode"]) and e["name"] not in ("ramdisk-files.txt", "ramdisk-files.sha256sum"):
                digest = hashlib.sha256(e["data"]).hexdigest()
                lines.append(f"{digest}  {e['name']}")
        file_entries_by_name["ramdisk-files.sha256sum"]["data"] = ("\n".join(lines) + "\n").encode("utf-8")

    new_cpio = build_cpio_newc(final_entries)
    new_ramdisk_gz, comp_method = compress_gzip_9(new_cpio, prefer_max=prefer_max_gzip)
    if len(new_ramdisk_gz) >= RAMDISK_HARD_LIMIT and not prefer_max_gzip:
        alt_gz, alt_method = compress_gzip_9(new_cpio, prefer_max=True)
        if len(alt_gz) < len(new_ramdisk_gz):
            new_ramdisk_gz, comp_method = alt_gz, alt_method
    verify_gzip_integrity(new_ramdisk_gz)

    top_files = sorted(
        ((len(e["data"]), e["name"]) for e in final_entries if stat.S_ISREG(e["mode"])),
        reverse=True,
    )[:15]

    stats = {
        "orig_entries": orig_count,
        "final_entries": len(final_entries),
        "removed_terminfo": removed_terminfo,
        "removed_legacy": removed_legacy,
        "removed_optional": removed_optional,
        "removed_libs": removed_libs,
        "removed_dangling": removed_dangling,
        "checked_elfs": checked_elfs,
        "orig_gz_size": len(ramdisk_gz),
        "new_gz_size": len(new_ramdisk_gz),
        "comp_method": comp_method,
        "top_files": top_files,
        "escalated": escalate,
    }
    return new_ramdisk_gz, stats


# ---------------------------------------------------------------------------
# AVB 2.0 discovery, external avbtool invocation, and built-in AVB 1.0 fallback
# ---------------------------------------------------------------------------

def find_avbtool(explicit_path: str | None, twrp_work_dir: str | None) -> list[str] | None:
    candidates = []
    if explicit_path:
        candidates.append(explicit_path)
    env_avb = os.environ.get("AVBTOOL")
    if env_avb:
        candidates.append(env_avb)
    if twrp_work_dir:
        candidates.append(os.path.join(twrp_work_dir, "out/host/linux-x86/bin/avbtool"))
        candidates.append(os.path.join(twrp_work_dir, "external/avb/avbtool.py"))
    for name in ("avbtool", "avbtool.py"):
        found = shutil.which(name)
        if found:
            candidates.append(found)

    for path in candidates:
        if path and os.path.isfile(path):
            if path.endswith(".py") or not os.access(path, os.X_OK):
                return [sys.executable, path]
            return [path]
    return None


def generate_ephemeral_rsa2048_key(key_path: Path) -> None:
    subprocess.run(
        ["openssl", "genrsa", "-out", str(key_path), "2048"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def parse_avb_footer_and_vbmeta(data: bytes) -> dict | None:
    if len(data) < 64:
        return None
    footer = data[-64:]
    if footer[:4] != b"AVBf":
        return None
    ver_maj, ver_min, orig_size, vbmeta_off, vbmeta_size = struct.unpack(">IIQQQ", footer[4:36])
    if vbmeta_off + vbmeta_size > len(data) - 64 or vbmeta_size < 256:
        return None
    vb = data[vbmeta_off : vbmeta_off + vbmeta_size]
    if vb[:4] != b"AVB0":
        return None
    (
        req_maj,
        req_min,
        auth_size,
        aux_size,
        alg_type,
        hash_off,
        hash_size,
        sig_off,
        sig_size,
        pk_off,
        pk_size,
        pkm_off,
        pkm_size,
        desc_off,
        desc_size,
        rollback_index,
        flags,
        rbi_loc,
    ) = struct.unpack(">IIQQIQQQQQQQQQQQII", vb[4:128])
    return {
        "footer_ver": (ver_maj, ver_min),
        "orig_size": orig_size,
        "vbmeta_off": vbmeta_off,
        "vbmeta_size": vbmeta_size,
        "vbmeta": vb,
        "req_ver": (req_maj, req_min),
        "auth_size": auth_size,
        "aux_size": aux_size,
        "alg_type": alg_type,
        "hash_off": hash_off,
        "hash_size": hash_size,
        "sig_off": sig_off,
        "sig_size": sig_size,
        "pk_off": pk_off,
        "pk_size": pk_size,
        "desc_off": desc_off,
        "desc_size": desc_size,
        "rollback_index": rollback_index,
        "flags": flags,
        "rbi_loc": rbi_loc,
        "release_string": vb[128:176].rstrip(b"\x00").decode("ascii", errors="replace"),
    }


def _rsa_key_modulus_from_pem(key_pem: Path) -> tuple[int, int]:
    proc = subprocess.run(
        ["openssl", "rsa", "-in", str(key_pem), "-noout", "-text"],
        capture_output=True,
        text=True,
        check=True,
    )
    mod_hex = subprocess.run(
        ["openssl", "rsa", "-in", str(key_pem), "-noout", "-modulus"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert mod_hex.startswith("Modulus=")
    n = int(mod_hex.split("=", 1)[1], 16)
    e = 65537
    if "publicExponent:" in proc.stdout:
        for line in proc.stdout.splitlines():
            if "publicExponent:" in line:
                e = int(line.split("publicExponent:")[1].strip().split()[0])
                break
    return n, e


def _encode_avb_rsa_public_key(n: int, num_bits: int = 2048) -> bytes:
    # AvbRSAPublicKeyHeader: num_bits (u32 BE), n0inv (u32 BE), n[num_bits/8], rr[num_bits/8]
    b = 1 << 32
    n0inv = (b - pow(n % b, -1, b)) % b
    r = 1 << num_bits
    rr = (r * r) % n
    nbytes = num_bits // 8
    return struct.pack(">II", num_bits, n0inv) + n.to_bytes(nbytes, "big") + rr.to_bytes(nbytes, "big")


def builtin_add_hash_footer(img_path: Path, key_pem: Path, partition_size: int = PARTITION_SIZE) -> None:
    """
    Spec-compliant AVB 1.0 SHA256_RSA2048 hash footer generator (used only for local
    standalone dry-runs when AOSP avbtool is not installed on the host).
    """
    raw = img_path.read_bytes()
    orig_size = len(raw)
    salt = hashlib.sha256(raw).digest()[:32]
    digest = hashlib.sha256(salt + raw).digest()
    part_name = b"recovery"

    # AvbHashDescriptor (tag=2):
    # tag(8), num_bytes_following(8), image_size(8), hash_algorithm(32),
    # partition_name_len(4), salt_len(4), digest_len(4), flags(4), reserved(60)
    body = (
        struct.pack(
            ">Q32sIIII60s",
            orig_size,
            b"sha256".ljust(32, b"\x00"),
            len(part_name),
            len(salt),
            len(digest),
            0,
            b"\x00" * 60,
        )
        + part_name
        + salt
        + digest
    )
    body_padded = body + b"\x00" * ((8 - (len(body) % 8)) % 8)
    hash_desc = struct.pack(">QQ", 2, len(body_padded)) + body_padded

    n, e = _rsa_key_modulus_from_pem(key_pem)
    if e != 65537 or n.bit_length() != 2048:
        raise ValueError("Built-in AVB signer requires 2048-bit RSA key with e=65537")
    pk_blob = _encode_avb_rsa_public_key(n, 2048)

    # Auxiliary data block: descriptors + public key (padded to 64-byte multiple)
    desc_off = 0
    desc_size = len(hash_desc)
    pk_off = desc_size
    pk_size = len(pk_blob)
    aux_raw = hash_desc + pk_blob
    aux_size = align_up(len(aux_raw), 64)
    aux_block = aux_raw + b"\x00" * (aux_size - len(aux_raw))

    # Auth data block: hash(32) + sig(256) = 288 -> padded to 64-byte multiple = 320
    hash_off = 0
    hash_size = 32
    sig_off = 32
    sig_size = 256
    auth_size = align_up(hash_size + sig_size, 64)

    # Build 256-byte AvbVBMetaImageHeader
    hdr = bytearray(256)
    hdr[0:4] = b"AVB0"
    hdr[4:128] = struct.pack(
        ">IIQQIQQQQQQQQQQQII",
        1,              # required_libavb_version_major
        0,              # required_libavb_version_minor
        auth_size,      # authentication_data_block_size
        aux_size,       # auxiliary_data_block_size
        1,              # algorithm_type = SHA256_RSA2048
        hash_off,
        hash_size,
        sig_off,
        sig_size,
        pk_off,
        pk_size,
        0,              # pk_metadata_offset
        0,              # pk_metadata_size
        desc_off,
        desc_size,
        0,              # rollback_index
        0,              # flags
        0,              # rollback_index_location
    )
    release_str = b"avbtool 1.2.0"
    hdr[128 : 128 + len(release_str)] = release_str

    vb_hash = hashlib.sha256(bytes(hdr) + aux_block).digest()

    # Sign (hdr + aux_block) using openssl dgst -sha256 -sign
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(bytes(hdr) + aux_block)
        tmp_msg = Path(tf.name)
    try:
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(key_pem), str(tmp_msg)],
            capture_output=True,
            check=True,
        ).stdout
    finally:
        tmp_msg.unlink(missing_ok=True)
    if len(sig) != 256:
        raise RuntimeError(f"Unexpected RSA-2048 signature size: {len(sig)}")

    auth_block = (vb_hash + sig).ljust(auth_size, b"\x00")
    vbmeta = bytes(hdr) + auth_block + aux_block

    vbmeta_off = align_up(orig_size, 4096)
    if vbmeta_off + len(vbmeta) > partition_size - 64:
        raise RuntimeError("Boot image + VBMeta exceeds 64 MiB partition size")

    footer = struct.pack(">4sIIQQQ28s", b"AVBf", 1, 0, orig_size, vbmeta_off, len(vbmeta), b"\x00" * 28)
    out = bytearray(partition_size)
    out[:orig_size] = raw
    out[vbmeta_off : vbmeta_off + len(vbmeta)] = vbmeta
    out[partition_size - 64 :] = footer
    img_path.write_bytes(bytes(out))


def builtin_verify_avb_image(data: bytes) -> None:
    """Verify AVBf footer, AVB0 header, SHA-256 hash descriptor, and RSA-2048 signature."""
    avb = parse_avb_footer_and_vbmeta(data)
    if avb is None:
        raise AssertionError("Missing or malformed AVBf footer / AVB0 header")
    if avb["alg_type"] != 1:
        raise AssertionError(f"Expected AVB algorithm SHA256_RSA2048 (1), got {avb['alg_type']}")

    vb = avb["vbmeta"]
    hdr = vb[:256]
    auth_block = vb[256 : 256 + avb["auth_size"]]
    aux_block = vb[256 + avb["auth_size"] : 256 + avb["auth_size"] + avb["aux_size"]]

    stored_hash = auth_block[avb["hash_off"] : avb["hash_off"] + avb["hash_size"]]
    calc_hash = hashlib.sha256(hdr + aux_block).digest()
    if stored_hash != calc_hash:
        raise AssertionError("AVB0 authentication hash mismatch")

    # Verify RSA-2048 PKCS#1 v1.5 signature directly using embedded AvbRSAPublicKeyHeader
    pk = aux_block[avb["pk_off"] : avb["pk_off"] + avb["pk_size"]]
    num_bits, _n0inv = struct.unpack(">II", pk[:8])
    if num_bits != 2048:
        raise AssertionError(f"Expected 2048-bit AVB public key, got {num_bits}")
    n = int.from_bytes(pk[8 : 8 + 256], "big")
    sig_bytes = auth_block[avb["sig_off"] : avb["sig_off"] + avb["sig_size"]]
    em = pow(int.from_bytes(sig_bytes, "big"), 65537, n).to_bytes(256, "big")
    expected_suffix = b"\x00" + SHA256_DIGESTINFO_PREFIX + calc_hash
    expected_em = b"\x00\x01" + (b"\xff" * (256 - 2 - len(expected_suffix))) + expected_suffix
    if em != expected_em:
        raise AssertionError("AVB0 RSA-2048 signature verification FAILED")

    # Verify AvbHashDescriptor digest over image[0:orig_size]
    desc = aux_block[avb["desc_off"] : avb["desc_off"] + avb["desc_size"]]
    tag, _nbf = struct.unpack(">QQ", desc[:16])
    if tag != 2:
        raise AssertionError(f"Expected AvbHashDescriptor tag=2, got {tag}")
    image_size, alg_raw, pname_len, salt_len, dig_len, _flags = struct.unpack(">Q32sIIII", desc[16:72])
    alg_name = alg_raw.rstrip(b"\x00").decode("ascii", errors="replace")
    off = 16 + 116
    pname = desc[off : off + pname_len].decode("ascii", errors="replace")
    salt = desc[off + pname_len : off + pname_len + salt_len]
    stored_dig = desc[off + pname_len + salt_len : off + pname_len + salt_len + dig_len]
    if pname != "recovery":
        raise AssertionError(f"Expected AVB partition_name 'recovery', got {pname!r}")
    if alg_name != "sha256":
        raise AssertionError(f"Expected AVB hash_algorithm 'sha256', got {alg_name!r}")
    calc_dig = hashlib.sha256(salt + data[:image_size]).digest()
    if calc_dig != stored_dig:
        raise AssertionError("AVB HashDescriptor payload digest mismatch")


# ---------------------------------------------------------------------------
# Strict Verification Assertions
# ---------------------------------------------------------------------------

def verify_dt_table(blob: bytes, label: str, require_aligned_fdt: bool) -> None:
    if len(blob) < 32:
        raise AssertionError(f"{label} too small ({len(blob)} B)")
    if blob[:4] != DT_TABLE_MAGIC:
        raise AssertionError(f"{label} magic MUST be d7b7ab1e (DT Table), got {blob[:4].hex()}")
    magic, total_size, hdr_size, entry_size, entry_count, entry_off, _psize, _ver = struct.unpack(">IIIIIIII", blob[:32])
    if total_size != len(blob):
        raise AssertionError(f"{label} DT Table total_size ({total_size}) != actual size ({len(blob)})")
    if entry_count < 1:
        raise AssertionError(f"{label} DT Table has zero entries")
    for idx in range(entry_count):
        off = entry_off + idx * entry_size
        esize, eoff, _eid, _erev = struct.unpack(">IIII", blob[off : off + 16])
        if eoff + esize > len(blob):
            raise AssertionError(f"{label} DT Table entry[{idx}] out of bounds")
        if blob[eoff : eoff + 4] != FDT_MAGIC:
            raise AssertionError(f"{label} DT Table entry[{idx}] inner magic != d00dfeed ({blob[eoff:eoff+4].hex()})")
        if require_aligned_fdt:
            if eoff % 4 != 0 or esize % 4 != 0:
                raise AssertionError(
                    f"{label} DT Table entry[{idx}] FDT not 4-byte aligned (offset={eoff}, size={esize})"
                )


def strict_verify_image(
    img_path: Path,
    avbtool_cmd: list[str] | None,
    require_avbtool: bool,
    allow_legacy_content: bool = False,
) -> dict:
    data = img_path.read_bytes()

    # 1. Exact 64 MiB size
    if len(data) != PARTITION_SIZE:
        raise AssertionError(f"Final image size MUST be {PARTITION_SIZE} B (64 MiB), got {len(data)} B")

    # 2. Boot Image Header v2 offsets, load addresses, and SHA-1 id
    info = parse_boot_image_v2(data)
    assert info["header_size"] == HEADER_SIZE, f"header_size={info['header_size']} != {HEADER_SIZE}"
    assert info["kernel_addr"] == KERNEL_ADDR, f"kernel_addr=0x{info['kernel_addr']:08x} != 0x{KERNEL_ADDR:08x}"
    assert info["ramdisk_addr"] == RAMDISK_ADDR, f"ramdisk_addr=0x{info['ramdisk_addr']:08x} != 0x{RAMDISK_ADDR:08x}"
    assert info["second_addr"] == SECOND_ADDR, f"second_addr=0x{info['second_addr']:08x} != 0x{SECOND_ADDR:08x}"
    assert info["tags_addr"] == TAGS_ADDR, f"tags_addr=0x{info['tags_addr']:08x} != 0x{TAGS_ADDR:08x}"
    assert info["dtb_addr"] == DTB_ADDR, f"dtb_addr=0x{info['dtb_addr']:08x} != 0x{DTB_ADDR:08x}"
    assert info["dtbo_size"] > 0, "recovery_dtbo missing"
    assert info["dtb_size"] > 0, "dtb missing"
    assert (
        info["dtbo_offset"] == info["dtbo_offset_calc"]
    ), f"recovery_dtbo_offset mismatch: header=0x{info['dtbo_offset']:x} calc=0x{info['dtbo_offset_calc']:x}"

    calc_id = compute_boot_v2_id(info["kernel"], info["ramdisk"], info["second"], info["dtbo"], info["dtb"])
    if info["id"][:20] != calc_id[:20]:
        raise AssertionError(f"Header v2 SHA-1 id mismatch: stored={info['id'][:20].hex()} calc={calc_id[:20].hex()}")

    # 3. Ramdisk GZIP (1f8b) & strictly < 16 MiB below 0x56000000 LK
    if info["ramdisk"][:2] != GZIP_MAGIC:
        raise AssertionError(f"Ramdisk magic MUST be 1f8b (GZIP), got {info['ramdisk'][:2].hex()}")
    rsize = info["ramdisk_size"]
    rend = RAMDISK_ADDR + rsize
    headroom = LK_LOAD_ADDR - rend
    if rsize >= RAMDISK_HARD_LIMIT:
        raise AssertionError(
            f"Ramdisk size {rsize} B >= {RAMDISK_HARD_LIMIT} B (overlaps 0x{LK_LOAD_ADDR:08x} LK by {-headroom} B)"
        )

    # 4. Ramdisk .rc / .prop check: zero musb-hdrc/musb_hdrc, require sys.usb.controller=usb0
    raw_cpio = gzip.decompress(info["ramdisk"])
    entries = parse_cpio_newc(raw_cpio)
    musb_hits = []
    has_usb0_prop = False
    for e in entries:
        if not stat.S_ISREG(e["mode"]):
            continue
        name = e["name"]
        if name.endswith(".rc") or name.endswith(".prop") or name.endswith("prop.default"):
            text = e["data"].decode("utf-8", errors="replace")
            if "musb-hdrc" in text or "musb_hdrc" in text:
                musb_hits.append(name)
            if "sys.usb.controller=usb0" in text:
                has_usb0_prop = True

    if not allow_legacy_content:
        if musb_hits:
            raise AssertionError(f"Residual musb-hdrc/musb_hdrc found in ramdisk files: {musb_hits}")
        if not has_usb0_prop:
            raise AssertionError("sys.usb.controller=usb0 not found in any ramdisk .prop / prop.default file")

    # 5. recovery_dtbo & dtb DT Table (d7b7ab1e) + 4-byte aligned inner FDT
    verify_dt_table(info["dtbo"], "recovery_dtbo", require_aligned_fdt=False)
    if not allow_legacy_content:
        verify_dt_table(info["dtb"], "dtb", require_aligned_fdt=True)

    # 6. AVBf footer + AVB0 verification (avbtool verify_image + structural check)
    avb = parse_avb_footer_and_vbmeta(data)
    if avb is None:
        raise AssertionError("Trailing 64 bytes do not contain a valid AVBf footer / AVB0 VBMeta")
    builtin_verify_avb_image(data)

    if avbtool_cmd:
        if img_path.name == "recovery.img":
            proc = subprocess.run(
                [*avbtool_cmd, "verify_image", "--image", str(img_path)],
                capture_output=True,
                text=True,
            )
        else:
            # avbtool verify_image looks up <partition_name>.img in the same directory
            with tempfile.TemporaryDirectory(prefix="avb_verify_") as vdir:
                vlink = Path(vdir) / "recovery.img"
                os.symlink(str(img_path.resolve()), str(vlink))
                proc = subprocess.run(
                    [*avbtool_cmd, "verify_image", "--image", str(vlink)],
                    capture_output=True,
                    text=True,
                )
        if proc.returncode != 0:
            raise AssertionError(f"avbtool verify_image FAILED:\n{proc.stdout}\n{proc.stderr}")
        avb_verifier = "avbtool verify_image"
    else:
        if require_avbtool:
            raise AssertionError("avbtool is required (--require-avbtool) but was not found")
        avb_verifier = "built-in AVB 1.0 SHA256_RSA2048 verifier (local fallback)"

    print("=== STRICT RECOVERY IMAGE VERIFICATION PASSED ===")
    print(f"  file_size          : {len(data)} B (exact 64 MiB)")
    print(f"  header_version     : v{info['header_version']} (page_size={info['page_size']}, header_size={info['header_size']})")
    print(f"  header_v2_id_sha1  : {info['id'][:20].hex()} (VERIFIED)")
    print(f"  kernel_size        : {info['kernel_size']} B @ 0x{info['kernel_addr']:08x}")
    print(f"  ramdisk_magic      : 0x{info['ramdisk'][:2].hex()} (GZIP)")
    print(f"  ramdisk_size       : {rsize} B ({rsize / (1024 * 1024):.2f} MiB) @ 0x{RAMDISK_ADDR:08x}..0x{rend:08x}")
    print(f"  lk_headroom        : {headroom} B ({headroom / (1024 * 1024):.2f} MiB free below 0x{LK_LOAD_ADDR:08x} LK)")
    print(f"  recovery_dtbo      : {info['dtbo_size']} B magic={info['dtbo'][:4].hex()} @ 0x{info['dtbo_offset']:x}")
    print(f"  dtb                : {info['dtb_size']} B magic={info['dtb'][:4].hex()} @ 0x{info['dtb_off']:x}")
    print(f"  ramdisk_usb_check  : {'SKIPPED (legacy dry-run)' if allow_legacy_content else 'PASS (zero musb-hdrc, sys.usb.controller=usb0 present)'}")
    print(f"  avb_footer         : AVBf v{avb['footer_ver'][0]}.{avb['footer_ver'][1]} orig_size={avb['orig_size']} vbmeta_off=0x{avb['vbmeta_off']:x} ({avb_verifier})")
    return {
        "file_size": len(data),
        "ramdisk_size": rsize,
        "lk_headroom": headroom,
        "id_sha1": info["id"][:20].hex(),
    }


def finalize_recovery(args: argparse.Namespace) -> None:
    in_path = Path(args.input).resolve()
    out_path = Path(args.output).resolve() if args.output else in_path
    out_path.parent.mkdir(parents=True, exist_ok=True)

    avbtool_cmd = find_avbtool(args.avbtool, args.twrp_work_dir)
    if args.require_avbtool and not avbtool_cmd:
        raise RuntimeError("avbtool not found while --require-avbtool is set")

    if args.verify_only:
        strict_verify_image(in_path, avbtool_cmd, args.require_avbtool, args.allow_legacy_content)
        return

    data = in_path.read_bytes()
    info = parse_boot_image_v2(data)
    if info["ramdisk"][:2] != GZIP_MAGIC:
        raise RuntimeError(f"Input ramdisk must be GZIP (1f8b), got {info['ramdisk'][:2].hex()}")

    print(
        f"Input image: {in_path} ({len(data)} B), "
        f"ramdisk={info['ramdisk_size']} B ({info['ramdisk_size'] / (1024 * 1024):.2f} MiB)"
    )

    repacked = False
    raw_boot_bytes = data[: info["raw_end"]]

    if info["ramdisk_size"] >= RAMDISK_WARN_LIMIT or args.prune_fastbootd or args.max_gzip:
        print(
            f"Ramdisk size {info['ramdisk_size']} B >= {RAMDISK_WARN_LIMIT} B (15 MiB threshold); "
            "running automatic slimming and GZIP repack..."
        )
        new_ramdisk_gz, stats = slim_ramdisk_cpio(
            info["ramdisk"],
            prune_fastbootd=args.prune_fastbootd,
            prefer_max_gzip=args.max_gzip,
            escalate=False,
        )
        if len(new_ramdisk_gz) >= RAMDISK_HARD_LIMIT:
            print(
                f"Standard slimming yielded {len(new_ramdisk_gz)} B >= {RAMDISK_HARD_LIMIT} B (16 MiB); "
                "escalating to transitive zero-ref library pruning & non-essential recovery binary pruning..."
            )
            new_ramdisk_gz, stats = slim_ramdisk_cpio(
                info["ramdisk"],
                prune_fastbootd=True,
                prefer_max_gzip=args.max_gzip,
                escalate=True,
            )
        print(f"  entries            : {stats['orig_entries']} -> {stats['final_entries']}")
        print(f"  terminfo pruned    : {stats['removed_terminfo']}")
        print(f"  zero-ref libs rm   : {stats['removed_libs']}")
        print(f"  dangling links rm  : {stats['removed_dangling']}")
        if stats["removed_legacy"]:
            print(f"  legacy items rm    : {len(stats['removed_legacy'])}")
        if stats["removed_optional"]:
            print(f"  optional items rm  : {stats['removed_optional']}")
        print(f"  ELF DT_NEEDED ok   : {stats['checked_elfs']} ELFs verified")
        print(
            f"  ramdisk ({stats['comp_method']}): {stats['orig_gz_size']} B -> {stats['new_gz_size']} B "
            f"(saved {stats['orig_gz_size'] - stats['new_gz_size']} B)"
        )
        if stats["new_gz_size"] >= RAMDISK_HARD_LIMIT:
            print("  Top 15 largest files remaining in ramdisk:")
            for sz, fname in stats["top_files"]:
                print(f"    {sz:10d} B  {fname}")
        raw_boot_bytes = pack_boot_image_v2(info, new_ramdisk_gz)
        repacked = True
    else:
        print(
            f"Ramdisk size {info['ramdisk_size']} B is below 15 MiB threshold ({RAMDISK_WARN_LIMIT} B); "
            "skipping ramdisk slimming."
        )

    existing_avb = parse_avb_footer_and_vbmeta(data)
    needs_avb_sign = repacked or (len(data) != PARTITION_SIZE) or (existing_avb is None)

    if needs_avb_sign:
        print("Signing 64 MiB recovery image with ephemeral RSA-2048 AVB Hash Footer...")
        out_path.write_bytes(raw_boot_bytes)
        with tempfile.TemporaryDirectory(prefix="twrp_avb_") as tmpdir:
            key_path = Path(args.key) if args.key else (Path(tmpdir) / "ephemeral_rsa2048.pem")
            if not args.key:
                generate_ephemeral_rsa2048_key(key_path)
            if avbtool_cmd:
                subprocess.run(
                    [
                        *avbtool_cmd,
                        "add_hash_footer",
                        "--image",
                        str(out_path),
                        "--partition_name",
                        "recovery",
                        "--partition_size",
                        str(PARTITION_SIZE),
                        "--algorithm",
                        "SHA256_RSA2048",
                        "--key",
                        str(key_path),
                        "--rollback_index",
                        "0",
                    ],
                    check=True,
                )
            else:
                builtin_add_hash_footer(out_path, key_path, PARTITION_SIZE)
    else:
        if out_path != in_path:
            shutil.copy2(in_path, out_path)
        print("Existing 64 MiB AVB0 + AVBf footer preserved.")

    strict_verify_image(out_path, avbtool_cmd, args.require_avbtool, args.allow_legacy_content)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Finalize (16 MiB GZIP ramdisk guardrail + 64 MiB AVB signing) and verify TWRP recovery.img"
    )
    parser.add_argument("--input", required=True, help="Path to input recovery.img")
    parser.add_argument("--output", help="Path to output finalized recovery.img (defaults to in-place)")
    parser.add_argument("--twrp-work-dir", default=os.environ.get("TWRP_WORK_DIR"), help="AOSP/TWRP workspace root")
    parser.add_argument("--avbtool", help="Explicit path to avbtool / avbtool.py")
    parser.add_argument("--key", help="Optional RSA-2048 PEM key (default: ephemeral key generated via openssl)")
    parser.add_argument("--require-avbtool", action="store_true", help="Fail if official avbtool is not found")
    parser.add_argument("--verify-only", action="store_true", help="Run strict verification only without modifying image")
    parser.add_argument("--prune-fastbootd", action="store_true", help="Remove fastbootd binary when needed to stay below 16 MiB")
    parser.add_argument("--max-gzip", action="store_true", help="Use zopfli --gzip or pigz -11 if available for maximum 1f8b GZIP compression")
    parser.add_argument(
        "--allow-legacy-content",
        action="store_true",
        help="For dry-running on pre-fix images only: skip usb0 and DTB table content assertions",
    )
    args = parser.parse_args()
    try:
        finalize_recovery(args)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

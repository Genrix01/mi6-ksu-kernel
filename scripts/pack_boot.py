#!/usr/bin/env python3
"""Clean boot.img inspector, config extractor, and repacker for Xiaomi Mi 6 (sagit).

Preserves the exact official LineageOS boot header, full appended DTB set (all DTBs),
and stock ramdisk byte-for-byte, swapping only the gzip-compressed kernel Image.
"""
import argparse
import gzip
import hashlib
import os
import re
import struct
import sys

PAGE = 4096
HEADER_LEN = 1632
MAX_BOOT_PART_SIZE = 67108864  # 64 MiB (BOARD_BOOTIMAGE_PARTITION_SIZE for sagit)
FDT_MAGIC = b"\xd0\x0d\xfe\xed"


def pad(data: bytes, page: int = PAGE) -> bytes:
    rem = len(data) % page
    return data if rem == 0 else data + b"\x00" * (page - rem)


def parse_boot(src_path: str):
    data = open(src_path, "rb").read()
    assert data[:8] == b"ANDROID!", f"Not an Android boot image: {src_path}"
    ks, ka, rs, ra, ss, sa, ta, ps = struct.unpack_from("<8I", data, 8)
    assert ps == PAGE, f"Unexpected page_size={ps}"
    assert ss == 0, f"Unexpected second_size={ss}"

    kernel_blob = data[ps : ps + ks]
    rd_off = ps + len(pad(kernel_blob, ps))
    ramdisk = data[rd_off : rd_off + rs]

    fdt_matches = list(re.finditer(FDT_MAGIC, kernel_blob))
    assert fdt_matches, "No appended FDT/DTB found in official boot.img"

    # Verify first FDT offset is the exact boundary of gzip(Image)
    fdt_start = fdt_matches[0].start()
    gz_part = kernel_blob[:fdt_start]
    raw_kernel = gzip.decompress(gz_part)
    dtb_blob = kernel_blob[fdt_start:]
    return {
        "orig": data,
        "header": bytearray(data[:HEADER_LEN]),
        "kernel_blob": kernel_blob,
        "raw_kernel": raw_kernel,
        "dtb_blob": dtb_blob,
        "dtb_count": len(fdt_matches),
        "ramdisk": ramdisk,
    }


def extract_config(src_path: str, out_cfg: str):
    info = parse_boot(src_path)
    raw = info["raw_kernel"]
    idx = raw.find(b"IKCFG_ST")
    assert idx != -1, "IKCFG_ST not found in stock kernel"
    end = raw.find(b"IKCFG_ED", idx)
    assert end != -1, "IKCFG_ED not found in stock kernel"
    cfg = gzip.decompress(raw[idx + 8 : end])
    with open(out_cfg, "wb") as f:
        f.write(cfg)
    print(f"[pack_boot] Extracted stock config ({len(cfg.splitlines())} lines) -> {out_cfg}")
    m = re.search(rb"Linux version [^\x00\n]+", raw)
    if m:
        print(f"[pack_boot] Stock banner: {m.group(0).decode('utf-8', 'ignore')}")
    print(f"[pack_boot] Stock DTBs preserved: {info['dtb_count']} ({len(info['dtb_blob'])} bytes)")


def repack_boot(src_path: str, kernel_gz_path: str, out_path: str):
    info = parse_boot(src_path)
    new_gz = open(kernel_gz_path, "rb").read()
    # Sanity check new kernel gzip
    new_raw = gzip.decompress(new_gz)
    m = re.search(rb"Linux version [^\x00\n]+", new_raw)
    assert m, "Could not locate Linux version banner in new kernel Image.gz"
    banner = m.group(0).decode("utf-8", "ignore")
    print(f"[pack_boot] New kernel banner: {banner}")

    has_ksu = (b"ksu_lsm_hook" in new_raw) or (b"KernelSU" in new_raw) or (b"SukiSU" in new_raw) or (b"com.sukisu.nova" in new_raw)
    assert has_ksu, "Sanity check FAILED: KSU/SukiSU symbols not found in compiled kernel!"
    print("[pack_boot] Verified: SukiSU/KSU symbols present in compiled kernel.")

    kernel_blob = new_gz + info["dtb_blob"]
    ramdisk = info["ramdisk"]
    hdr = info["header"]

    struct.pack_into("<I", hdr, 8, len(kernel_blob))
    struct.pack_into("<I", hdr, 16, len(ramdisk))
    struct.pack_into("<I", hdr, 24, 0)

    sha = hashlib.sha1()
    sha.update(kernel_blob)
    sha.update(ramdisk)
    sha.update(struct.pack("<III", len(kernel_blob), len(ramdisk), 0))
    hdr[576:608] = sha.digest() + b"\x00" * 12

    img = bytearray(hdr) + b"\x00" * (PAGE - HEADER_LEN)
    img += pad(kernel_blob, PAGE)
    img += pad(ramdisk, PAGE)

    if len(img) > MAX_BOOT_PART_SIZE:
        sys.exit(f"ERROR: repacked boot.img ({len(img)}) exceeds 64 MiB partition size!")

    with open(out_path, "wb") as f:
        f.write(img)

    # Reverse verification of output boot.img
    chk = parse_boot(out_path)
    assert chk["dtb_count"] == info["dtb_count"], f"DTB count mismatch: {chk['dtb_count']} != {info['dtb_count']}"
    assert chk["ramdisk"] == ramdisk, "Ramdisk mismatch after repack!"
    h256 = hashlib.sha256(img).hexdigest()
    print(f"[pack_boot] SUCCESS: {out_path} ({len(img)} bytes, {len(img)/1048576:.2f} MiB)")
    print(f"[pack_boot] Reverse check OK: dtb_count={chk['dtb_count']}, ramdisk exact match")
    print(f"[pack_boot] SHA256={h256}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="Official LineageOS boot.img")
    ap.add_argument("--extract-config", help="Extract kernel .config to this path")
    ap.add_argument("--kernel-gz", help="Compiled arch/arm64/boot/Image.gz")
    ap.add_argument("--out", help="Output repacked boot.img")
    args = ap.parse_args()

    if args.extract_config:
        extract_config(args.src, args.extract_config)
    if args.kernel_gz:
        if not args.out:
            sys.exit("--out is required when --kernel-gz is set")
        repack_boot(args.src, args.kernel_gz, args.out)


if __name__ == "__main__":
    main()

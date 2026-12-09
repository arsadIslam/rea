#!/usr/bin/env python3
"""
idm_installer_unpack.py — unpacker for Internet Download Manager (IDM) installers.

The IDM installer (idman*.exe) is a small 32-bit stub PE with a large overlay
appended after the PE sections. The overlay is a sequence of zlib-compressed
records. The first record is an install manifest/script listing the payload
file names; every following record is one payload file, in manifest order.

Record layout (all little-endian):

    offset  size  field
    0       4     uncompressed size (uint32)
    4       4     compressed   size (uint32)
    8       8     FILETIME #1  (creation)
    16      8     FILETIME #2  (last access)
    24      8     FILETIME #3  (last write)
    32      N     zlib stream  (N = compressed size)

The manifest is plain text of the form:

    <LNK5=PROG,N="Internet Download Manager"<P5="IDMan.exe"><RUN>
    ...

File names may contain '\\' path separators (e.g. "Languages\\idm_fr.lng").

This tool does NOT include, bundle, or redistribute any IDM/Tonec binaries;
it only reads an installer you already possess and writes its contents to disk,
for interoperability / research purposes.

Usage:
    python3 idm_installer_unpack.py <installer.exe> <output_dir> [--list]
"""
import argparse
import os
import re
import struct
import sys
import zlib

RECORD_HEADER = 32  # 2x uint32 + 3x FILETIME(8)
FILETIME_EPOCH_DELTA = 11644473600  # seconds between 1601-01-01 and 1970-01-01


def find_overlay_start(data: bytes) -> int:
    """Return the file offset where the PE overlay (appended data) begins."""
    if data[:2] != b"MZ":
        raise ValueError("not a PE/MZ file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("bad PE signature")
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    sect = pe + 24 + opt_size
    end = 0
    for i in range(nsec):
        o = sect + i * 40
        raw_size, raw_off = struct.unpack_from("<II", data, o + 16)
        end = max(end, raw_off + raw_size)
    return end


def ft_to_unix(ft: int):
    return None if ft == 0 else ft / 1e7 - FILETIME_EPOCH_DELTA


def parse_manifest(raw: bytes):
    """Extract the ordered list of payload file names from the manifest record."""
    return [m.decode("latin1") for m in re.findall(rb'<P\d+="([^"]+)"', raw)]


def iter_records(data: bytes, start: int):
    """Yield (uncompressed_size, filetimes, decompressed_bytes) for each record."""
    pos = start
    while pos + RECORD_HEADER < len(data):
        usize, csize = struct.unpack_from("<II", data, pos)
        fts = struct.unpack_from("<QQQ", data, pos + 8)
        blob = data[pos + RECORD_HEADER:]
        if blob[:1] != b"\x78":  # zlib magic (0x78 = CMF for deflate)
            break
        d = zlib.decompressobj()
        try:
            raw = d.decompress(blob)
        except zlib.error:
            break
        used = len(blob) - len(d.unused_data)
        yield usize, fts, raw
        pos += RECORD_HEADER + used


def unpack(installer: str, out_dir: str, list_only: bool = False):
    data = open(installer, "rb").read()
    start = find_overlay_start(data)
    records = list(iter_records(data, start))
    if not records:
        raise SystemExit("no records found — unrecognized installer format")

    manifest_raw = records[0][2]
    names = parse_manifest(manifest_raw)
    print(f"overlay starts at 0x{start:x}; {len(records)} records; "
          f"{len(names)} files in manifest")

    if list_only:
        for i, n in enumerate(names, 1):
            print(f"  P{i}: {n}")
        return

    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "install_manifest.txt"), "wb") as f:
        f.write(manifest_raw)

    written = 0
    for idx, (usize, fts, raw) in enumerate(records[1:]):
        if idx >= len(names):
            break
        rel = names[idx].replace("\\", os.sep)
        dest = os.path.join(out_dir, rel)
        os.makedirs(os.path.dirname(dest) or out_dir, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(raw)
        wt, at = ft_to_unix(fts[2]), ft_to_unix(fts[1])
        if wt:
            os.utime(dest, (at or wt, wt))
        written += 1
    print(f"extracted {written} files to {out_dir}/")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Unpack an IDM installer overlay.")
    ap.add_argument("installer", help="path to idman*.exe")
    ap.add_argument("output_dir", nargs="?", default="idm-extracted",
                    help="directory to extract into (default: idm-extracted)")
    ap.add_argument("--list", action="store_true",
                    help="list manifest file names without extracting")
    args = ap.parse_args(argv)
    unpack(args.installer, args.output_dir, list_only=args.list)


if __name__ == "__main__":
    main()

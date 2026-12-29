"""Fetch and unpack a pinned Amazon lidar OTA, entirely read-only.

The OTA is an Amazon-signed ZIP carrying a ChromeOS-style CrAU delta
payload. Field numbers here were verified against the real 8888 package;
unknown protobuf fields are skipped by wire type so minor format growth
stays harmless. This module never talks to a device and never writes
outside the requested output directory.
"""

from __future__ import annotations

import hashlib
import bz2
import lzma
import struct
import urllib.request
import zipfile
from pathlib import Path

# Amazon serves full OTAs from CloudFront without authentication. The URL
# and digest are pinned so an owner flashes exactly the reviewed bytes.
KNOWN_RELEASES: dict[str, dict[str, str]] = {
    "NS65751-8888N": {
        "version_name": "Fire OS 6575.1 (NS65751/8888N)",
        "build_code": "13759592580",
        "recorded": "2026-11-25",
        "url": "https://d1s31zyz7dcc2d.cloudfront.net/2026/11/25/"
               "3228223f-36ee-4109-9c14-26c2fdd7332b/"
               "update-kindle-lidar-NS65751_user_8888_0013759592580.bin",
        "sha256": "367bfae2c11f0d602847cc2f2d25a631a1aff0f0e06198920b7452a7a4a8ee76",
    },
}

HEADER_SIZE = 24  # magic(4) + major(4) + minor(4) + manifest_size(8) + sig_size(4)
CHUNK = 1024 * 1024
XZ_MAGIC = b"\xfd7zXZ\x00"
OP_NAMES = {0: "REPLACE", 1: "REPLACE_BZ", 2: "MOVE", 3: "BSDIFF",
            4: "SOURCE_COPY", 5: "SOURCE_BSDIFF", 6: "ZERO", 7: "DISCARD",
            8: "REPLACE_XZ", 9: "PUFFDIFF", 10: "REPLACE_ZSTD"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(release: str, out_dir: Path) -> Path:
    """Stream the pinned OTA and refuse any byte drift."""
    info = KNOWN_RELEASES.get(release)
    if info is None:
        raise ValueError(f"unknown release {release}; known: {sorted(KNOWN_RELEASES)}")
    out_dir.mkdir(parents=True, exist_ok=True)
    dest = out_dir / Path(info["url"]).name
    if dest.exists():
        if sha256(dest.read_bytes()) == info["sha256"]:
            print(f"OTA_PRESENT {dest.name} bytes={dest.stat().st_size}")
            return dest
        print("OTA_REDOWNLOAD hash-drift")
        dest.unlink()
    print(f"OTA_DOWNLOAD {info['url']}", flush=True)
    with urllib.request.urlopen(info["url"], timeout=120) as response, \
            open(dest, "wb") as sink:
        done = 0
        while block := response.read(CHUNK):
            sink.write(block)
            done += len(block)
            print(f"OTA_PROGRESS {done}", flush=True)
    current = sha256(dest.read_bytes())
    if current != info["sha256"]:
        dest.unlink()
        raise ValueError(f"OTA hash mismatch: {current} != {info['sha256']}")
    print(f"OTA_DOWNLOAD_OK {dest.name} bytes={dest.stat().st_size}")
    return dest


def _varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = result = 0
    while True:
        byte = buf[i]
        i += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, i
        shift += 7


def _extent(blob: bytes) -> tuple[int, int]:
    """Decode one Extent message: start_block (field 1), num_blocks (field 2)."""
    start = count = 0
    for field, value in _fields(blob):
        if field == 1 and not isinstance(value, bytes):
            start = value
        elif field == 2 and not isinstance(value, bytes):
            count = value
    return start, count


def _fields(buf: bytes):
    i, n = 0, len(buf)
    while i < n:
        tag, i = _varint(buf, i)
        field, wire = tag >> 3, tag & 7
        if wire == 0:
            value, i = _varint(buf, i)
        elif wire == 2:
            size, i = _varint(buf, i)
            value = buf[i:i + size]
            i += size
        elif wire == 5:
            value = buf[i:i + 4]
            i += 4
        elif wire == 1:
            value = buf[i:i + 8]
            i += 8
        else:
            return
        yield field, value


def parse_package(package: Path) -> dict:
    """Open the OTA zip and decode the CrAU manifest plus properties."""
    with zipfile.ZipFile(package) as archive:
        for required in ("payload.bin", "payload_properties.txt", "ota.prop"):
            if required not in archive.namelist():
                raise ValueError(f"OTA zip misses {required}")
        payload = archive.read("payload.bin")
        props = dict(line.split("=", 1) for line in
                     archive.read("payload_properties.txt").decode("ascii").splitlines()
                     if "=" in line)
        ota_prop = archive.read("ota.prop").decode("utf-8", "replace")
    if payload[:4] != b"CrAU":
        raise ValueError("payload.bin is not a CrAU payload")
    major, minor = struct.unpack_from(">II", payload, 4)
    manifest_size = struct.unpack_from(">Q", payload, 12)[0]
    manifest = payload[HEADER_SIZE:HEADER_SIZE + manifest_size]
    # Between manifest and data blob sits one length-prefixed Signatures
    # protobuf field; data offsets in install ops are relative to its end.
    pos = HEADER_SIZE + manifest_size
    tag, pos = _varint(payload, pos)
    sig_len, pos = _varint(payload, pos)
    if tag >> 3 != 1 or tag & 7 != 2:
        raise ValueError("unexpected signatures block layout in payload")
    blob_base = pos + sig_len
    print(f"OTA_SIG_BLOCK bytes={sig_len} data_base={blob_base}")
    partitions = []
    for field, blob in _fields(manifest):
        if field != 13 or not isinstance(blob, bytes):
            if field == 3 and not isinstance(blob, bytes):
                partitions and None
            continue
        name, infos, ops = "", {}, []
        for pf, pv in _fields(blob):
            if pf == 1 and isinstance(pv, bytes):
                name = pv.decode()
            elif pf == 7 and isinstance(pv, bytes):  # NewPartitionInfo
                for nf, nv in _fields(pv):
                    if nf == 1 and not isinstance(nv, bytes):
                        infos["new_size"] = nv
                    elif nf == 2 and isinstance(nv, bytes):
                        infos["new_sha256"] = nv.hex()
            elif pf == 8 and isinstance(pv, bytes):  # InstallOp
                op: dict = {"dst_blocks": [], "src_blocks": []}
                for of, ov in _fields(pv):
                    if of == 1 and not isinstance(ov, bytes):
                        op["type"] = OP_NAMES.get(ov, ov)
                    elif of == 2 and not isinstance(ov, bytes):
                        op["data_offset"] = ov
                    elif of == 3 and not isinstance(ov, bytes):
                        op["data_length"] = ov
                    elif of == 6 and isinstance(ov, bytes):  # dst_extents
                        op["dst_blocks"].append(_extent(ov))
                    elif of == 7 and isinstance(ov, bytes):  # src_extents
                        op["src_blocks"].append(_extent(ov))
                ops.append(op)
        partitions.append({"name": name, "new_size": infos.get("new_size", 0),
                           "new_sha256": infos.get("new_sha256", ""), "ops": ops})
    print(f"OTA_MANIFEST_OK version={major}.{minor} partitions={len(partitions)}")
    for part in partitions:
        types = {}
        for op in part["ops"]:
            types[op["type"]] = types.get(op["type"], 0) + 1
        print(f"  {part['name']:10s} new_size={part['new_size']:>10d} "
              f"ops={len(part['ops']):>4d} {types}")
    return {"payload": payload, "props": props, "ota_prop": ota_prop,
            "partitions": partitions, "manifest_size": manifest_size,
            "blob_base": blob_base}


def extract_compressed_region(payload: bytes, start: int, length: int) -> bytes:
    """Decompress every xz or bzip2 stream inside [start, start+length).

    Amazon mixes REPLACE_XZ (xz streams) and REPLACE_BZ (bzip2 streams,
    magic BZh) within one partition. Dispatch per stream magic; streams
    can repeat, so walk until the region is consumed.
    """
    out = bytearray()
    pos = start
    end = start + length
    while pos < end:
        magic = payload[pos:pos + 6]
        if magic[:3] == b"BZh" and payload[pos + 3:pos + 4].isdigit():
            # bzip2: one stream per op; decompress to the natural end
            out += bz2.decompress(payload[pos:end])
            break  # bz2.decompress consumed trailing whitespace/newlines itself
        if magic != XZ_MAGIC:
            nxt = payload.find(XZ_MAGIC, pos, end)
            if nxt < 0:
                break
            pos = nxt
            continue
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        i = pos
        step = CHUNK
        stalled = 0
        while not decoder.eof:
            chunk = payload[i:min(i + step, end)]
            grown_before = len(out)
            out += decoder.decompress(chunk)
            i += step
            if not chunk and len(out) == grown_before:
                stalled += 1
                if stalled > 2:
                    break
            else:
                stalled = 0
            if decoder.unused_data:
                i -= len(decoder.unused_data)
                break
        pos = max(i, pos + 1)
    return bytes(out)


def assemble_partition(parsed: dict, payload: bytes, name: str) -> bytes:
    """Materialize a partition from its REPLACE-family ops, verify the hash.

    Ops are applied in manifest order: REPLACE* copies payload bytes to the
    target blocks, ZERO fills its extents with zeros, DISCARD skips. SOURCE_*
    and MOVE depend on the old slot contents and are refused for now.
    """
    part = next((p for p in parsed["partitions"] if p["name"] == name), None)
    if part is None:
        raise ValueError(f"partition {name} not in manifest")
    block_size = 4096
    image = bytearray(max(part["new_size"],
                          max((start + count for op in part["ops"]
                               for start, count in op["dst_blocks"]), default=0)
                          * block_size))
    for op in part["ops"]:
        kind = op["type"]
        span = sum(count for _, count in op["dst_blocks"]) * block_size
        if kind == "REPLACE":
            at = parsed["blob_base"] + op["data_offset"]
            blob = payload[at:at + op["data_length"]]
        elif kind in ("REPLACE_BZ", "REPLACE_XZ", "REPLACE_ZSTD"):
            blob = extract_compressed_region(payload, parsed["blob_base"] + op["data_offset"],
                                     op["data_length"])
            if len(blob) < span:
                blob += bytes(span - len(blob))
            elif len(blob) > span and span:
                blob = blob[:span]
        elif kind == "ZERO":
            blob = bytes(span)
        elif kind == "DISCARD":
            blob = bytes(span)
        else:
            raise ValueError(f"{name}: op {kind} needs old-slot data; not supported yet")
        for start, count in op["dst_blocks"]:
            need = count * block_size
            take, blob = blob[:need], blob[need:]
            if len(take) < need:
                take += bytes(need - len(take))
            image[start * block_size:start * block_size + need] = take
    digest = sha256(bytes(image[:part["new_size"]]))
    if part["new_sha256"] and digest != part["new_sha256"]:
        raise ValueError(f"{name}: assembled image hash {digest[:16]} != "
                         f"{part['new_sha256'][:16]}")
    print(f"OTA_PARTITION_ASSEMBLED {name} bytes={len(image)} sha256={digest}")
    return bytes(image)

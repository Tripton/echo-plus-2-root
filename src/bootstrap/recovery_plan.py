"""Validate an owner's full eMMC dump against a downloaded full lidar OTA.

This module is deliberately offline. Its JSON plan is the input check for
the live flash command; it never contacts the Echo or writes eMMC.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from capture import SECTOR, USER_BYTES, WINDOW, check_gpt
from ota import parse_package

CHUNK = 8 << 20
SLOT_PARTS = ("lk", "boot", "system", "tee1", "tee2")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_dump(dump: Path, part: str, offset: int, length: int) -> bytes:
    """Read a dump range, checking each contributing chunk against its manifest."""
    out = bytearray()
    while len(out) < length:
        pos = offset + len(out)
        base = pos // CHUNK * CHUNK
        stem = f"{base:012x}"
        image = dump / part / f"{stem}.bin"
        sidecar = dump / part / f"{stem}.json"
        meta = json.loads(sidecar.read_text())
        chunk = image.read_bytes()
        if (meta.get("part") != part or meta.get("offset") != base or
                meta.get("length") != len(chunk) or
                meta.get("sha256") != sha256(chunk)):
            raise ValueError(f"dump chunk verification failed: {image}")
        within = pos - base
        take = min(length - len(out), len(chunk) - within)
        if take <= 0:
            raise ValueError(f"dump range outside chunk: {image}")
        out += chunk[within:within + take]
    return bytes(out)


def load_capture(dump: Path) -> tuple[dict, bytes, bytes, dict]:
    """Accept either the legacy full dump or `recover-firmware capture`."""
    if (dump / "capture-report.json").is_file():
        report = json.loads((dump / "capture-report.json").read_text())
        primary = (dump / "gpt-primary-window.bin").read_bytes()
        backup = (dump / "gpt-backup-window.bin").read_bytes()
        preloader = (dump / "preloader-from-sram.bin").read_bytes()
        if (report.get("user_bytes") != USER_BYTES or
                len(report.get("cid", "")) != 32 or
                len(report.get("meid_sha256", "")) != 64 or
                sha256(preloader) != report.get("preloader_sha256") or
                sha256(primary) != report.get("primary_sha256") or
                sha256(backup) != report.get("backup_sha256")):
            raise ValueError("capture report, preloader or GPT hashes differ")
        return report, primary, backup, {}
    identity = json.loads((dump / "identity.json").read_text())
    if (identity.get("user_bytes") != USER_BYTES or
            identity.get("boot1_bytes") != 4194304 or
            identity.get("boot2_bytes") != 4194304 or
            identity.get("chunk_bytes") != CHUNK or
            len(identity.get("cid", "")) != 32):
        raise ValueError("unsupported or incomplete full eMMC dump identity")
    primary = read_dump(dump, "user", 0, WINDOW)
    backup = read_dump(dump, "user", USER_BYTES - WINDOW, WINDOW)
    boot_hashes = {part: sha256(read_dump(dump, part, 0, identity[f"{part}_bytes"]))
                   for part in ("boot1", "boot2")}
    return identity, primary, backup, boot_hashes


def _full_partition(part: dict) -> None:
    """Refuse delta operations, holes and overlapping destination extents."""
    size = part["new_size"]
    if not size or size % 4096 or not part["new_sha256"]:
        raise ValueError(f"{part['name']}: missing aligned size or SHA256")
    spans = []
    for op in part["ops"]:
        if op["type"] not in {"REPLACE", "REPLACE_BZ", "REPLACE_XZ", "REPLACE_ZSTD", "ZERO", "DISCARD"}:
            raise ValueError(f"{part['name']}: delta op {op['type']} needs an old-slot image")
        for start, count in op["dst_blocks"]:
            if count <= 0:
                raise ValueError(f"{part['name']}: zero-sized extent")
            spans.append((start * 4096, (start + count) * 4096))
    spans.sort()
    end = 0
    for start, next_end in spans:
        if start != end:
            raise ValueError(f"{part['name']}: gap or overlap at {end}")
        end = next_end
    if end != size:
        raise ValueError(f"{part['name']}: extent coverage {end} != {size}")


def make_plan(dump: Path, ota: Path, expected_sha256: str) -> dict:
    identity, primary, backup, boot_hashes = load_capture(dump)
    gpt = check_gpt(primary, backup)
    if ((identity.get("gpt_primary_sha256", identity.get("primary_sha256")) != gpt["primary_sha256"]) or
            (identity.get("gpt_backup_sha256", identity.get("backup_sha256")) != gpt["backup_sha256"])):
        raise ValueError("dump identity GPT hashes differ")
    digest = hashlib.sha256()
    with ota.open("rb") as stream:
        while block := stream.read(1 << 20):
            digest.update(block)
    if digest.hexdigest() != expected_sha256.lower():
        raise ValueError("OTA SHA256 differs from the requested download")
    package = parse_package(ota)
    props = dict(line.split("=", 1) for line in package["ota_prop"].splitlines() if "=" in line)
    if (props.get("product") != "lidar" or
            props.get("package") != "com.amazon.lidar.android.os" or
            props.get("binary_type") != "full" or
            props.get("key_type") != "release-keys"):
        raise ValueError("OTA is not a full release package for lidar")
    partitions = {p["name"]: p for p in package["partitions"]}
    layout = gpt["partitions"]
    targets = {}
    for name in SLOT_PARTS:
        if name not in partitions:
            raise ValueError(f"OTA missing {name}")
        part = partitions[name]
        _full_partition(part)
        copies = [name] if name.startswith("tee") else [f"{name}_a", f"{name}_b"]
        for copy in copies:
            if part["new_size"] > layout[copy]["bytes"]:
                raise ValueError(f"{name} image exceeds {copy}")
        targets[name] = {"image_bytes": part["new_size"], "image_sha256": part["new_sha256"],
                         "partition_bytes": layout[copies[0]]["bytes"]}
    return {"cid": identity["cid"], "user_bytes": USER_BYTES,
            "meid_sha256": identity.get("meid_sha256"),
            "gpt_primary_sha256": gpt["primary_sha256"],
            "gpt_backup_sha256": gpt["backup_sha256"],
            "boot_hashes": boot_hashes, "ota_sha256": expected_sha256.lower(),
            "version": props.get("version_name"), "version_number": props.get("version_number"),
            "targets": targets, "slot_policy": "write inactive slot, verify, then activate"}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dump", type=Path, required=True)
    ap.add_argument("--ota", type=Path, required=True)
    ap.add_argument("--sha256", required=True, help="expected SHA256 of downloaded OTA")
    ap.add_argument("--output", type=Path, help="write JSON plan to this file")
    args = ap.parse_args()
    plan = make_plan(args.dump, args.ota, args.sha256)
    result = json.dumps(plan, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(result)
    print(result, end="")


if __name__ == "__main__":
    main()

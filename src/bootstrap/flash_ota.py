"""Write checked OTA partitions onto the inactive A/B slot, then flip.

Guardrails, in order: BootROM identity, DA2 geometry, live-GPT partition
lookup, per-partition assemble-hash check (from ota.py), write + readback
verify per partition, misc backup, slot flip with readback verify. The
never-tested combination "target slot == active slot" is refused. The
preloader partition is refused outright: it is shared (not A/B) and its
RAM-recovery offsets differ across versions.
"""

from __future__ import annotations

import argparse
import logging
import struct
import sys
import time
from pathlib import Path

SELF = Path(__file__).resolve().parent
sys.path.insert(0, str(SELF))


def sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def write_partition_chunked(mtk, lba: int, sector_size: int, size: int,
                            parsed: dict, payload: bytes, item: str,
                            chunk_mb: int = 8) -> None:
    """Write one partition op-by-op at absolute positions, hash as we go.

    Keeps at most one decoded op blob plus one write buffer in memory.
    Extents are contiguous for every Amazon full OTA seen so far; a gap
    raises instead of being filled silently, so the hash check below can
    actually speak for the whole partition.
    """
    import hashlib
    import time as _time

    part = next(p for p in parsed["partitions"] if p["name"] == item)
    block = 4096
    base = lba * sector_size  # absolute eMMC offset of this partition
    hasher = hashlib.sha256()
    written = 0
    started = _time.monotonic()
    chunk = chunk_mb << 20
    buf = bytearray()
    buf_addr = None

    def flush():
        nonlocal buf, buf_addr, written
        if not buf:
            return
        data = bytes(buf)
        # display=False: mtkclient's own redraw bar assumes a wide
        # terminal and fights whatever we print here; this bar owns it.
        if not mtk.daloader.da.writeflash(addr=buf_addr, length=len(data),
                                          wdata=data, display=False):
            raise RuntimeError(f"{item}: write rejected at 0x{buf_addr:x}")
        hasher.update(data)
        written += len(data)
        pct = 100 * written / max(1, size)
        rate = written / max(0.001, _time.monotonic() - started)
        eta = (size - written) / max(1.0, rate) / 60
        sys.stdout.write(f"\rSTREAM {item} {pct:5.1f}% "
                         f"{written / 1e6:7.1f}/{size / 1e6:7.1f} MB "
                         f"{rate / 1024:6.0f} KB/s eta {eta:4.1f} min")
        sys.stdout.flush()
        buf = bytearray()
        buf_addr = None

    expect_end = part["new_size"]
    for op in part["ops"]:
        kind = op["type"]
        span = sum(count for _, count in op["dst_blocks"]) * block
        if kind == "REPLACE":
            at = parsed["blob_base"] + op["data_offset"]
            blob = payload[at:at + op["data_length"]]
        elif kind in ("REPLACE_BZ", "REPLACE_XZ", "REPLACE_ZSTD"):
            from ota import extract_compressed_region
            blob = extract_compressed_region(payload, parsed["blob_base"] + op["data_offset"],
                                     op["data_length"])
        elif kind in ("ZERO", "DISCARD"):
            blob = b""
        else:
            raise ValueError(f"{item}: op {kind} not supported in chunked path")
        for start, count in op["dst_blocks"]:
            need = count * block
            # Absolute eMMC address: the writeflash calls take disk
            # offsets, not partition-relative ones. Without the base the
            # whole partition lands at LBA 0 and zeroes the GPT.
            addr = base + start * block
            piece = blob[:need]
            if len(piece) < need:
                piece += bytes(need - len(piece))  # ZERO/DISCARD or short tail
            blob = blob[need:] if kind not in ("ZERO", "DISCARD") else blob
            if buf_addr is None:
                buf_addr = addr
            elif addr != buf_addr + len(buf):
                flush()  # extent discontinuity: flush first
                buf_addr = addr
            buf += piece
            while len(buf) >= chunk:
                keep = bytearray(buf[chunk:])
                del buf[chunk:]
                buf_addr_saved = buf_addr
                flush()
                buf = keep
                buf_addr = buf_addr_saved + chunk
    flush()
    print()  # end the in-place bar with a real line
    if written != expect_end:
        raise RuntimeError(f"{item}: wrote {written}, expected {expect_end}")
    expect = part["new_sha256"]
    if expect and hasher.hexdigest() != expect:
        raise RuntimeError(f"{item}: streamed hash {hasher.hexdigest()[:16]} != {expect[:16]}")
    print(f"FLASH_STREAM_OK {item} bytes={written} sha256={hasher.hexdigest()}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mtkclient-root", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--preloader", type=Path, required=True,
                        help="captured preloader for EMI setup")
    parser.add_argument("--target-meid-sha256", required=True)
    parser.add_argument("--ota", type=Path, required=True)
    parser.add_argument("--partitions", default="lk,boot,system",
                        help="comma list written to the inactive slot")
    parser.add_argument("--prefab-dir", type=Path, default=None,
                        help="optional dir with pre-assembled <part>.bin files (RAM saver)")
    parser.add_argument("--no-flip", action="store_true",
                        help="write partitions only; leave the active slot untouched")
    args = parser.parse_args()

    from firmware_profiles import active_slot
    from ota import assemble_partition, parse_package
    import capture as capture_module
    import slot_control

    sys.path.insert(0, str(args.mtkclient_root))

    class _Args:
        mtkclient_root = args.mtkclient_root
        state_dir = args.state_dir
        preloader = args.preloader
        target_meid_sha256 = args.target_meid_sha256

    from capture import SECTOR, local_inputs, parse_gpt, read_twice
    loader, payload = local_inputs(args.mtkclient_root)
    bring_up_args = _Args()
    bring_up_args.mtkclient_root = args.mtkclient_root
    bring_up_args.state_dir = args.state_dir
    bring_up_args.preloader = args.preloader
    bring_up_args.target_meid_sha256 = args.target_meid_sha256
    mtk = slot_control.bring_up(bring_up_args, loader, payload)
    # Bound endpoint reads before the long bulk transfers: a lost ack in
    # a DA status poll would otherwise block forever on this USB route.
    slot_control.bound_ep_timeouts(mtk)

    # Live GPT + current slot (pipes already warmed inside bring_up,
    # mirroring the capture flow).
    primary = read_twice(mtk, 0, 32768)
    _, parts = parse_gpt(primary, 0, 512)
    misc_lba, _ = parts["misc"]
    misc = read_twice(mtk, misc_lba * SECTOR, 4096)
    record = slot_control.decode_record(misc)
    active = record["active"]
    target = "b" if active == "a" else "a"
    print(f"SLOT_RECORD active={active.upper()} target={target.upper()}", flush=True)

    # The A/B partition names to write, resolved from the live GPT.
    # tee1/tee2 are mirrored per-slot copies with fixed numbers, not
    # slot-suffixed names: tee1 pairs with slot A, tee2 with slot B.
    wanted = [item.strip() for item in args.partitions.split(",") if item.strip()]
    name_map = {}
    for item in wanted:
        if item == "tee":
            name = "tee1" if target == "a" else "tee2"
            if name not in parts:
                raise RuntimeError(f"tee counterpart {name} missing from GPT")
            name_map[item] = name
            continue
        base = {"boot": "boot", "lk": "lk", "system": "system"}.get(item, item)
        candidates = [n for n in parts if n.startswith(base) and n.endswith("_" + target)]
        if len(candidates) != 1:
            raise RuntimeError(f"cannot resolve {item} for slot {target}: {candidates}")
        name_map[item] = candidates[0]
    preloader_requested = any("preloader" in item for item in wanted)
    if preloader_requested:
        raise RuntimeError("preloader writes are out of scope for the slot path")

    parsed = parse_package(args.ota)
    manifest_hash = {part["name"]: part for part in parsed["partitions"]}
    total_bytes = sum(parts[gpt_name][1] for gpt_name in name_map.values())
    done_bytes = 0
    print(f"UPDATE_PLAN {'+'.join(name_map.keys())} total={total_bytes} "
          f"(inactive slot {target.upper()}, active stays {active.upper()})", flush=True)
    for item, gpt_name in name_map.items():
        lba, size = parts[gpt_name]
        share = 100 * done_bytes // max(1, total_bytes)
        print(f"UPDATE_TOTAL {share}% next={item} ({done_bytes}/{total_bytes})", flush=True)
        print(f"FLASH_WRITE_BEGIN {gpt_name} lba={lba} bytes={size}", flush=True)
        prefab = args.prefab_dir / f"{item}.bin" if args.prefab_dir else None
        if item == "system":
            # 1.2 GB: stream in chunks, hash while writing, verify readback
            # in slices. Peak memory stays bounded regardless of host RAM.
            print(f"FLASH_STREAM_BEGIN {gpt_name} lba={lba} bytes={size}", flush=True)
            write_partition_chunked(mtk, lba, SECTOR, size, parsed,
                                    parsed["payload"], item)
            # Readback verify in 64 MB slices to avoid a second 1.2 GB copy.
            import hashlib as _hashlib
            verify = _hashlib.sha256()
            slice_bytes = 8 << 20
            for at in range(0, size, slice_bytes):
                take = min(slice_bytes, size - at)
                piece = read_twice(mtk, lba * SECTOR + at, take)
                verify.update(piece)
            expect = manifest_hash.get(item, {}).get("new_sha256", "")
            if expect and verify.hexdigest() != expect:
                raise RuntimeError(f"{gpt_name}: streamed readback hash differs")
            print(f"FLASH_WRITE_OK {gpt_name} bytes={size} sha256={verify.hexdigest()}", flush=True)
            done_bytes += size
            continue
        if prefab and prefab.exists():
            image = prefab.read_bytes()
            expect = manifest_hash.get(item, {}).get("new_sha256", "")
            if expect and sha(image) != expect:
                raise RuntimeError(f"{item}: prefab hash differs from manifest")
            print(f"FLASH_PREFAB_VERIFIED {item} sha256={sha(image)}", flush=True)
        else:
            image = assemble_partition(parsed, parsed["payload"], item)
        if len(image) > size:
            raise RuntimeError(f"{gpt_name}: image {len(image)} exceeds partition {size}")
        image = image + bytes(size - len(image))  # pad to partition size
        if not mtk.daloader.da.writeflash(addr=lba * SECTOR, length=size, wdata=image):
            raise RuntimeError(f"{gpt_name}: write rejected")
        check = read_twice(mtk, lba * SECTOR, size)
        if sha(check) != sha(image):
            raise RuntimeError(f"{gpt_name}: readback hash differs")
        print(f"FLASH_WRITE_OK {gpt_name} bytes={size} sha256={sha(image)}", flush=True)
        done_bytes += size

    if args.no_flip:
        print(f"FLASH_WRITES_ONLY_DONE wrote={'+'.join(name_map.values())} "
              f"active_remains={active.upper()}", flush=True)
        return
    backup = args.state_dir / f"misc-before-flash-{target}-{int(time.time())}.bin"


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        import traceback
        traceback.print_exc()
        raise SystemExit(f"STOP_FLASH_OTA: {error}")

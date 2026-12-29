"""Recover a lidar Echo from its own verified dump and a full OTA.

Run `plan` offline first. `apply` waits for this same Echo in BootROM,
repairs its primary GPT if needed, writes the inactive slot, verifies all
written bytes, repairs cache if needed, and activates the new slot last.
BOOT1/BOOT2, preloader, persist, userdata and RPMB are never written.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

from capture import SECTOR, USER_BYTES, WINDOW, local_inputs, parse_gpt, read_twice
from flash_ota import write_partition_chunked
from ota import assemble_partition, parse_package
from recovery_plan import load_capture, make_plan
from slot_control import bring_up, bound_ep_timeouts, build_switch, decode_record


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_once(mtk, addr: int, length: int) -> bytes:
    data = mtk.daloader.da.readflash(addr, length, "", parttype="user", display=False)
    if not data or len(data) != length:
        raise RuntimeError(f"short eMMC read at 0x{addr:x}")
    return bytes(data)


def checked_write(mtk, addr: int, data: bytes, label: str) -> None:
    if not mtk.daloader.da.writeflash(addr=addr, length=len(data), parttype="user",
                                     wdata=data, display=False):
        raise RuntimeError(f"{label}: write rejected")
    digest = hashlib.sha256()
    for at in range(0, len(data), 8 << 20):
        take = min(8 << 20, len(data) - at)
        digest.update(read_once(mtk, addr + at, take))
    if digest.hexdigest() != sha(data):
        raise RuntimeError(f"{label}: readback differs")
    print(f"WRITE_VERIFIED {label} bytes={len(data)} sha256={digest.hexdigest()}", flush=True)


def apply(args: argparse.Namespace, plan: dict) -> None:
    if not args.mtkclient_root or not args.preloader or not args.target_meid_sha256:
        raise ValueError("apply needs --mtkclient-root, --preloader and --target-meid-sha256")
    args.state_dir.mkdir(parents=True, exist_ok=True)
    _, primary_gpt, backup_gpt, _ = load_capture(args.dump)
    _, dump_parts = parse_gpt(primary_gpt, 0, SECTOR)
    if args.cache_image:
        cache_image = args.cache_image.read_bytes()
        if (len(cache_image) != dump_parts["cache"][1] or
                sha(cache_image) != args.cache_sha256.lower() or
                cache_image[1080:1082] != b"\x53\xef"):
            raise ValueError("cache image size, SHA256 or ext4 magic differs")
    else:
        cache_image = None
    class DeviceArgs:
        mtkclient_root = args.mtkclient_root
        state_dir = args.state_dir
        preloader = args.preloader
        target_meid_sha256 = args.target_meid_sha256
    loader, payload = local_inputs(args.mtkclient_root)
    mtk = bring_up(DeviceArgs, loader, payload)
    bound_ep_timeouts(mtk)
    try:
        emmc = mtk.daloader.daconfig.storage.emmc
        if emmc.user_size != USER_BYTES or bytes(emmc.cid).hex() != plan["cid"]:
            raise RuntimeError("connected eMMC CID or size differs from dump")
        live_backup = read_twice(mtk, USER_BYTES - WINDOW, WINDOW)
        if live_backup != backup_gpt:
            raise RuntimeError("live backup GPT differs from dump; refusing recovery")
        live_primary = read_twice(mtk, 0, WINDOW)
        misc_addr = dump_parts["misc"][0] * SECTOR
        misc = read_twice(mtk, misc_addr, 4096)
        slot = decode_record(misc)["active"]
        target = "b" if slot == "a" else "a"
        cache_addr = dump_parts["cache"][0] * SECTOR
        cache_head = read_twice(mtk, cache_addr, 4096)
        cache_valid = cache_head[1080:1082] == b"\x53\xef"
        if not cache_valid and cache_image is None:
            raise RuntimeError("cache has no ext4 superblock; provide --cache-image and --cache-sha256")
        print(f"DEVICE_PREFLIGHT_OK cid={plan['cid']} active={slot} target={target} "
              f"primary_gpt_matches={live_primary[:17408] == primary_gpt[:17408]} "
              f"cache_ext4={cache_valid}", flush=True)

        # Only the 34 primary GPT sectors are repaired. The 64 KiB backup
        # window already matched the owner dump byte for byte.
        if live_primary[:17408] != primary_gpt[:17408]:
            checked_write(mtk, 0, primary_gpt[:17408], "primary_gpt")
            live_primary = read_twice(mtk, 0, WINDOW)
        _, live_parts = parse_gpt(live_primary, 0, SECTOR)
        if live_parts != dump_parts:
            raise RuntimeError("live GPT partition layout differs from dump")

        package = parse_package(args.ota)
        names = {p["name"]: p for p in package["partitions"]}
        for item, name in (("lk", f"lk_{target}"), ("boot", f"boot_{target}"),
                           ("system", f"system_{target}"), (f"tee{1 if target == 'a' else 2}",
                            f"tee{1 if target == 'a' else 2}")):
            lba, size = live_parts[name]
            addr = lba * SECTOR
            if item == "system":
                write_partition_chunked(mtk, lba, SECTOR, size, package,
                                        package["payload"], item)
                digest = hashlib.sha256()
                for at in range(0, size, 8 << 20):
                    digest.update(read_once(mtk, addr + at, min(8 << 20, size - at)))
                    if at % (128 << 20) == 0:
                        print(f"SYSTEM_READBACK {at + min(8 << 20, size - at)}/{size}", flush=True)
                if digest.hexdigest() != names[item]["new_sha256"]:
                    raise RuntimeError("system readback SHA256 differs from OTA")
                print(f"SYSTEM_VERIFIED {name} sha256={digest.hexdigest()}", flush=True)
            else:
                image = assemble_partition(package, package["payload"], item)
                image += bytes(size - len(image))
                if sha(read_twice(mtk, addr, size)) == sha(image):
                    print(f"ALREADY_MATCHES {name}", flush=True)
                else:
                    checked_write(mtk, addr, image, name)

        if not cache_valid:
            checked_write(mtk, cache_addr, cache_image, "fresh_cache_ext4")
        if args.no_flip:
            print(f"STAGED_ONLY target={target}; misc unchanged", flush=True)
            return
        saved = args.state_dir / f"misc-before-recovery-{int(time.time())}.bin"
        saved.write_bytes(misc)
        new_misc = build_switch(misc, target)
        checked_write(mtk, misc_addr, new_misc, "misc_slot_switch")
        if decode_record(read_twice(mtk, misc_addr, 4096))["active"] != target:
            raise RuntimeError("new active slot differs")
        print(f"FIRMWARE_UPDATE_DONE active_slot={target}", flush=True)
    finally:
        try:
            mtk.port.close()
        except Exception:
            pass


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=("plan", "apply"))
    ap.add_argument("--dump", type=Path, required=True)
    ap.add_argument("--ota", type=Path, required=True)
    ap.add_argument("--sha256", required=True, help="expected SHA256 of downloaded OTA")
    ap.add_argument("--mtkclient-root", type=Path)
    ap.add_argument("--preloader", type=Path, help="preloader-from-sram.bin captured from this Echo")
    ap.add_argument("--target-meid-sha256", help="MEID hash captured from this Echo")
    ap.add_argument("--state-dir", type=Path, default=Path("local/device"))
    ap.add_argument("--cache-image", type=Path, help="fresh ext4 image, exact cache partition size")
    ap.add_argument("--cache-sha256", help="expected SHA256 of cache image")
    ap.add_argument("--no-flip", action="store_true", help="stage inactive slot without activation")
    args = ap.parse_args()
    if bool(args.cache_image) != bool(args.cache_sha256):
        ap.error("--cache-image and --cache-sha256 are a pair")
    plan = make_plan(args.dump, args.ota, args.sha256)
    print(json.dumps(plan, indent=2, sort_keys=True), flush=True)
    if args.command == "apply":
        apply(args, plan)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(f"RECOVERY_STOP: {error}") from error

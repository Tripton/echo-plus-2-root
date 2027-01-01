"""Back up eMMC boot regions, then optionally install the pinned 8888 preloader.

Backup and apply are separate BootROM sessions. Apply requires the saved full
BOOT1/BOOT2 images to match the live chip before writing BOOT1. BOOT2 is never
written. The normal firmware updater does not invoke this module.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path

from capture import USER_BYTES, local_inputs
from ota import assemble_partition, parse_package
from recovery_plan import load_capture, make_plan
from slot_control import bound_ep_timeouts, bring_up

BOOT_BYTES = 4 << 20
OTA_PRELOADER_BYTES = 151552
OTA_PRELOADER_SHA256 = "e290979b87ff6e9d01e2551d525d9d89ba1434d7fa4723c43d0a20c54e47818c"
SRAM_PRELOADER_SHA256 = "cd2d76ef7e9f7df301c21b1f0631b4e32dc4402b922c7cf3a590e2108135fae0"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def boot_read(mtk, part: str) -> bytes:
    first = mtk.daloader.da.readflash(0, BOOT_BYTES, "", parttype=part, display=False)
    second = mtk.daloader.da.readflash(0, BOOT_BYTES, "", parttype=part, display=False)
    if not first or not second or len(first) != BOOT_BYTES or bytes(first) != bytes(second):
        raise RuntimeError(f"{part}: two full boot-region reads differ")
    return bytes(first)


def check_boot1(image: bytes, sram: bytes) -> None:
    if (len(image) != BOOT_BYTES or image[:9] != b"EMMC_BOOT" or
            image[0x800:0x800 + len(sram)] != sram or
            sram[:8] != bytes.fromhex("4d4d4d0138000000")):
        raise RuntimeError("BOOT1 does not contain this Echo's captured SRAM preloader")


def save_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def backed_up(args, mtk, report: dict, sram: bytes) -> None:
    if args.backup.exists():
        raise RuntimeError("backup directory already exists; choose a fresh path")
    boot1 = boot_read(mtk, "boot1")
    boot2 = boot_read(mtk, "boot2")
    check_boot1(boot1, sram)
    args.backup.mkdir(mode=0o700, parents=True)
    if args.backup.stat().st_mode & 0o077:
        raise RuntimeError("backup directory must have mode 0700")
    save_new(args.backup / "boot1.bin", boot1)
    save_new(args.backup / "boot2.bin", boot2)
    manifest = {"cid": report["cid"], "meid_sha256": report["meid_sha256"],
                "sram_sha256": sha(sram), "boot1_sha256": sha(boot1),
                "boot2_sha256": sha(boot2), "boot_bytes": BOOT_BYTES}
    save_new(args.backup / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
    dir_fd = os.open(args.backup, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    print(f"PRELOADER_BACKUP_READY {args.backup}", flush=True)
    print("Copy this entire private directory to another drive before apply.", flush=True)


def checked_backup(args, report: dict, sram: bytes) -> tuple[bytes, bytes]:
    manifest = json.loads((args.backup / "manifest.json").read_text())
    boot1 = (args.backup / "boot1.bin").read_bytes()
    boot2 = (args.backup / "boot2.bin").read_bytes()
    if (set(manifest) != {"cid", "meid_sha256", "sram_sha256", "boot1_sha256",
                          "boot2_sha256", "boot_bytes"} or
            manifest["cid"] != report["cid"] or
            manifest["meid_sha256"] != report["meid_sha256"] or
            manifest["sram_sha256"] != sha(sram) or
            manifest["boot_bytes"] != BOOT_BYTES or
            len(boot1) != BOOT_BYTES or len(boot2) != BOOT_BYTES or
            sha(boot1) != manifest["boot1_sha256"] or
            sha(boot2) != manifest["boot2_sha256"]):
        raise RuntimeError("private boot-region backup differs from this Echo")
    check_boot1(boot1, sram)
    return boot1, boot2


def target_image(args) -> bytes:
    package = parse_package(args.ota)
    target = assemble_partition(package, package["payload"], "preloader")
    if (len(target) != OTA_PRELOADER_BYTES or sha(target) != OTA_PRELOADER_SHA256 or
            sha(target[0x800:0x800 + 146484]) != SRAM_PRELOADER_SHA256 or
            target[:9] != b"EMMC_BOOT"):
        raise RuntimeError("OTA preloader differs from the tested 8888 image")
    return target


def apply(args, mtk, report: dict, sram: bytes) -> None:
    old1, old2 = checked_backup(args, report, sram)
    target = target_image(args)
    live1 = boot_read(mtk, "boot1")
    live2 = boot_read(mtk, "boot2")
    if live1 != old1 or live2 != old2:
        raise RuntimeError("live BOOT1/BOOT2 differ from the saved backup")
    if any(old1[len(target):]):
        raise RuntimeError("BOOT1 contains data beyond the OTA image; layout needs review")
    expected = target + old1[len(target):]
    if live1 == expected:
        print("PRELOADER_ALREADY_MATCHES; BOOT1 and BOOT2 unchanged", flush=True)
        return
    print("WRITING_PRELOADER_BOOT1: do not disconnect power or USB", flush=True)
    if not mtk.daloader.da.writeflash(addr=0, length=len(target), parttype="boot1",
                                     wdata=target, display=False):
        raise RuntimeError("BOOT1 preloader write rejected")
    if boot_read(mtk, "boot1") != expected or boot_read(mtk, "boot2") != old2:
        raise RuntimeError("boot-region readback differs; keep the saved backup")
    print(f"PRELOADER_UPGRADE_VERIFIED boot1_sha256={sha(expected)}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action", choices=("backup", "apply"))
    ap.add_argument("--dump", type=Path, required=True)
    ap.add_argument("--backup", type=Path, required=True)
    ap.add_argument("--ota", type=Path)
    ap.add_argument("--sha256")
    ap.add_argument("--mtkclient-root", type=Path, required=True)
    ap.add_argument("--preloader", type=Path, required=True)
    ap.add_argument("--target-meid-sha256", required=True)
    ap.add_argument("--state-dir", type=Path, required=True)
    args = ap.parse_args()
    report, _, _, _ = load_capture(args.dump)
    sram = args.preloader.read_bytes()
    if (report.get("meid_sha256") != args.target_meid_sha256 or
            sha(sram) != report.get("preloader_sha256")):
        raise RuntimeError("captured Echo identity or preloader differs")
    if args.action == "apply":
        if not args.ota or not args.sha256:
            ap.error("apply needs the pinned 8888 OTA")
        make_plan(args.dump, args.ota, args.sha256)
        checked_backup(args, report, sram)
        target_image(args)
        print("PRELOADER_OFFLINE_PREFLIGHT_OK", flush=True)
    loader, payload = local_inputs(args.mtkclient_root)
    mtk = bring_up(args, loader, payload)
    bound_ep_timeouts(mtk)
    try:
        emmc = mtk.daloader.daconfig.storage.emmc
        if (emmc.user_size != USER_BYTES or bytes(emmc.cid).hex() != report["cid"] or
                emmc.boot1_size != BOOT_BYTES or emmc.boot2_size != BOOT_BYTES):
            raise RuntimeError("connected eMMC CID or boot-region size differs")
        if args.action == "backup":
            backed_up(args, mtk, report, sram)
        else:
            apply(args, mtk, report, sram)
    finally:
        try:
            mtk.port.close()
        except Exception:
            pass


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(f"PRELOADER_STOP: {error}") from error

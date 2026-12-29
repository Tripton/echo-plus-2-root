"""Read and switch the checked older A/B boot slot record, guarded.

misc holds the boot_ctrl record at offset 0x360: five bytes of magic and
then one packed byte per slot. Low nibble = priority (higher wins), bit 7
= successful, bits 4-6 = remaining tries. This tool reads that record in
place and, for an explicit slot switch, rewrites only the two slot bytes
after backing the original page up. Nothing else on the eMMC is touched.
"""

from __future__ import annotations

import argparse
import logging
import struct
import sys
import time
from pathlib import Path

RECORD_OFFSET = 0x360
RECORD_MAGIC = bytes.fromhex("0041424201")
_EP_READ_LIMIT_MS = 15000
_EP_WRITE_LIMIT_MS = 5000
_MAXTIMEOUT_LADDER = 6


def bound_ep_timeouts(mtk=None) -> None:
    """Cap every endpoint read on this connection at 5 s.

    mtkclient captures ``self.usbread`` (and thus ``EP_IN``) at
    __init__ time, so patching the UsbClass method afterwards never
    reaches an already-built DA2. Wrapping the live endpoint object
    covers both the preloader and the DA channel. On a lost ack the
    read returns empty instead of blocking forever, letting mtkclient's
    error paths and our retries move on.
    """
    from mtkclient.Library.Connection import usblib

    def make_holder(endpoint, out_endpoint=None):
        holder = type("BoundedEP", (), {})()

        def bounded_read(size, timeout=None):
            try:
                return endpoint.read(size, _EP_READ_LIMIT_MS)
            except Exception:
                return b""

        def bounded_write(data, timeout=None):
            # UsbClass.write calls EP_OUT.write(data) with no timeout;
            # libusb then blocks forever on a stalled bulk-out.
            try:
                return out_endpoint.write(data, _EP_WRITE_LIMIT_MS)
            except Exception:
                return 0

        holder.read = bounded_read
        holder.write = bounded_write if out_endpoint is not None else endpoint.write
        holder.wMaxPacketSize = getattr(endpoint, "wMaxPacketSize", 512)
        holder.bEndpointAddress = getattr(endpoint, "bEndpointAddress", 0x81)
        holder._bounded_ep = True
        return holder

    targets = []
    if mtk is not None:
        cdc = getattr(mtk.port, "cdc", None)
        if cdc is not None and cdc.EP_IN is not None:
            targets.append(("cdc", cdc))
        da = getattr(mtk.daloader, "da", None)
        if da is not None and getattr(da, "cdc", None) is not None:
            targets.append(("da", da.cdc))
    for _, cdc in targets:
        if not getattr(getattr(cdc, "EP_IN", None), "_bounded_ep", False):
            cdc.EP_IN = make_holder(cdc.EP_IN, getattr(cdc, "EP_OUT", None))
            cdc.EP_OUT = cdc.EP_IN

    # mtkclient's status polls default to maxtimeout=100; with the 5 s
    # endpoint cap that is a ~17 minute stall per lost ack. Cap the
    # ladder at 6 tries so a lost ack costs ~60 s instead.
    def bound_ladder(orig):
        # usblib.UsbClass.usbread names the cap "maxtimeout", the DA's
        # devicehandler.usbread names it "timeout", and callers pass
        # whichever fits their connection (sometimes as a keyword). Pick
        # the spelling from the wrapped function's own signature.
        import inspect
        try:
            names = inspect.signature(orig).parameters
        except (TypeError, ValueError):
            names = {}
        cap_name = "timeout" if "timeout" in names else "maxtimeout"

        def usbread(*args, **kwargs):
            # Normalise every caller flavour (resplen/maxtimeout by
            # keyword, resplen positional, nested wrappers) into
            # orig(resplen, cap, **rest): the cap always positional,
            # never keyword, so no binding can ever see it twice.
            resplen = kwargs.pop("resplen", None)
            cap = kwargs.pop("maxtimeout", None)
            if cap is None:
                cap = kwargs.pop("timeout", None)
            if resplen is None and args:
                resplen = args[0]
                args = args[1:]
            if cap is None and len(args) >= 2:
                cap = args[1]
                args = args[2:]
            if cap is None:
                if resplen is not None:
                    return orig(resplen, *args, **kwargs)
                return orig(*args, **kwargs)
            return orig(resplen, _MAXTIMEOUT_LADDER, *args, **kwargs)
        return usbread

    if mtk is not None:
        mtk.port.usbread = bound_ladder(mtk.port.usbread)
        da = getattr(mtk.daloader, "da", None)
        if da is not None:
            da.usbread = bound_ladder(da.usbread)
    # Class-level fallback for connections built later.
    original = usblib.UsbClass.usbread

    def usbread(self, resplen=None, maxtimeout=100, w_max_packet_size=None):
        return original(self, resplen, maxtimeout, w_max_packet_size)

    usblib.UsbClass.usbread = usbread


def sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def decode_record(misc: bytes) -> dict:
    """Return the packed meaning of both slot bytes and the active winner."""
    if len(misc) != 4096 or misc[RECORD_OFFSET:RECORD_OFFSET + 5] != RECORD_MAGIC:
        raise RuntimeError("misc boot_ctrl magic/version missing")
    a, b = misc[RECORD_OFFSET + 5:RECORD_OFFSET + 7]

    def unpack(value: int) -> dict:
        priority = value & 15
        successful = bool(value & 0x80)
        tries = (value >> 4) & 7
        bootable = priority > 0 and (successful or tries > 0)
        return {"byte": f"{value:02x}", "priority": priority,
                "successful": successful, "tries": tries, "bootable": bootable}

    slots = {"a": unpack(a), "b": unpack(b)}
    if slots["a"]["priority"] == slots["b"]["priority"]:
        raise RuntimeError("A/B slot priorities tie; refusing to guess")
    winner = "a" if slots["a"]["priority"] > slots["b"]["priority"] else "b"
    if not slots[winner]["bootable"]:
        raise RuntimeError(f"highest-priority slot {winner.upper()} is not bootable")
    return {"slots": slots, "active": winner}


def build_switch(misc: bytes, target: str) -> bytes:
    """Rewrite only the two slot bytes so `target` boots next.

    The target gets the highest priority with the successful bit set and
    zero remaining tries (matching what a stock OTA transition leaves
    behind). The losing slot keeps its successful bit so it stays a
    fallback, but is demoted one step below the target.
    """
    record = decode_record(misc)
    other = "b" if target == "a" else "a"
    out = bytearray(misc)
    other_successful = record["slots"][other]["successful"]
    out[RECORD_OFFSET + 5 + ("ab".index(target))] = 0x80 | 15
    out[RECORD_OFFSET + 5 + ("ab".index(other))] = (0x80 if other_successful else 0x40) | 14
    return bytes(out)


def bring_up(args: argparse.Namespace, loader: Path, payload: Path):
    """BootROM handshake, Kamakiri bypass, DA2 upload, storage checks.

    Mirrors the guarded capture sequence step for step; read-only until a
    `set` write happens after explicit user intent.
    """
    sys.path.insert(0, str(args.mtkclient_root))
    from capture import DA2_SHA256, EMI_SHA256, SECTOR, USER_BYTES
    from mtkclient.Library.mtk_class import Mtk
    from mtkclient.config.mtk_config import MtkConfig

    config = MtkConfig(loglevel=logging.INFO)
    config.ptype = "kamakiri2" if sys.platform.startswith("linux") else "kamakiri"
    config.payloadfile = str(payload)
    config.loader = str(loader)
    config.hwparam_path = str(args.state_dir)
    config.skipwdt = False
    mtk = Mtk(config=config, loglevel=logging.INFO)
    print("WAIT_FOR_BOOTROM: hold Action and reconnect power now", flush=True)
    if not mtk.preloader.init():
        raise RuntimeError("BootROM handshake failed")
    # The BROM/payload/DA1 stages all read through cdc endpoints whose
    # acks can vanish on the full-speed route; bound them from here on
    # instead of only after bring_up returned (bound_ep_timeouts is
    # idempotent and re-wraps any cdc object created later).
    bound_ep_timeouts(mtk)
    meid = mtk.config.meid
    if (mtk.config.hwcode != 0x8167 or not mtk.config.is_brom or
            not isinstance(meid, (bytes, bytearray, memoryview)) or len(meid) != 16):
        raise RuntimeError("connected BootROM identity differs")
    meid_hash = sha(bytes(meid))
    if args.target_meid_sha256 and meid_hash != args.target_meid_sha256:
        raise RuntimeError("connected BootROM is not the captured Echo")
    print("CHECKPOINT_BROM_ID_OK", flush=True)
    print("RELEASE_ACTION_NOW: BootROM identified", flush=True)
    if any(mtk.config.target_config[name] for name in
           ("sbc", "daa", "memread", "memwrite", "cmdC8")):
        mtk = mtk.bypass_security()
        if mtk is None:
            raise RuntimeError("Kamakiri failed")
    status = mtk.preloader.get_target_config(display=False)
    if any(status.values()):
        raise RuntimeError("BootROM security flags remain enabled")
    mtk.config.target_config = status
    dc = mtk.daloader.daconfig
    entry = dc.setup()
    if entry is None or entry.hw_code != 0x8167:
        raise RuntimeError("DA selection differs")
    dc.extract_emi(str(args.preloader))
    if dc.emiver != 28 or dc.emi is None or sha(dc.emi) != EMI_SHA256:
        raise RuntimeError("EMI setup differs")
    mtk.daloader.set_da()
    if not mtk.daloader.da.upload_da1():
        raise RuntimeError("DA1 did not synchronize")
    # da.cdc is a fresh connection object after the stage-1 handoff;
    # bound it too so send_emi/boot_to/get_emmc_info cannot hang on a
    # lost ack either.
    bound_ep_timeouts(mtk)
    if mtk.daloader.da.get_connection_agent() != b"brom" or dc.da2 is None or \
            sha(dc.da2) != DA2_SHA256:
        raise RuntimeError("DA2 differs")
    mtk.daloader.da.set_reset_key(0x68)
    mtk.daloader.da.set_checksum_level(0)
    if not mtk.daloader.da.send_emi(dc.emi):
        raise RuntimeError("DA1 rejected checked EMI")
    if not mtk.daloader.da.boot_to(entry.region[2].m_start_addr, dc.da2):
        raise RuntimeError("DA2 did not synchronize")
    # mtk.port now points at the DA connection; its usbread was never
    # wrapped (get_emmc_info polls it with maxtimeout=0).
    bound_ep_timeouts(mtk)
    emmc = mtk.daloader.da.get_emmc_info(display=False)
    if emmc is None or emmc.block_size != SECTOR or emmc.user_size != USER_BYTES:
        raise RuntimeError("eMMC USER geometry differs")
    storage = dc.storage
    storage.flashtype = "emmc"
    storage.emmc = emmc
    storage.set_flash_size()
    print("CHECKPOINT_DA2_READY", flush=True)
    return mtk


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mtkclient-root", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--preloader", type=Path, required=True)
    parser.add_argument("--target-meid-sha256", required=True)
    parser.add_argument("command", choices=("show", "set"))
    parser.add_argument("slot", nargs="?", choices=("a", "b"))
    args = parser.parse_args()
    if args.command == "set" and not args.slot:
        parser.error("`set` needs a target slot")

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from capture import SECTOR, local_inputs, parse_gpt, read_twice
    loader, payload = local_inputs(args.mtkclient_root)
    mtk = bring_up(args, loader, payload)

    # Locate misc from the live GPT rather than a pinned offset.
    primary = read_twice(mtk, 0, 32768)
    _, parts = parse_gpt(primary, 0, 512)
    if parts.get("misc") is None:
        raise RuntimeError("misc partition missing from live GPT")
    misc_lba, _ = parts["misc"]
    misc = read_twice(mtk, misc_lba * SECTOR, 4096)
    record = decode_record(misc)
    print(f"SLOT_RECORD active={record['active'].upper()} "
          f"a={record['slots']['a']} b={record['slots']['b']}", flush=True)
    if args.command == "show":
        print("SLOT_SHOW_READY read-only", flush=True)
        return

    target = args.slot
    if record["active"] == target:
        print(f"SLOT_SWITCH_NOOP already active={target.upper()}")
        return
    new_misc = build_switch(misc, target)
    backup = args.state_dir / f"misc-before-slot-{target}-{int(time.time())}.bin"
    backup.write_bytes(misc)
    print(f"MISC_BACKUP {backup.name} sha256={sha(misc)}", flush=True)
    print(f"CHECKPOINT_SWITCH_TO_{target.upper()}_ARMED: writing misc now", flush=True)
    if not mtk.daloader.da.writeflash(addr=misc_lba * SECTOR, length=4096, wdata=new_misc):
        raise RuntimeError("misc write rejected by DA")
    check_back = read_twice(mtk, misc_lba * SECTOR, 4096)
    if check_back != new_misc:
        raise RuntimeError("misc readback differs from written record")
    record2 = decode_record(check_back)
    print(f"CHECKPOINT_SLOT_ACTIVE_{record2['active'].upper()}_OK", flush=True)
    print(f"SLOT_SET_DONE active={record2['active'].upper()} "
          f"(revert anytime with: slot set {'a' if target == 'b' else 'b'})", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(f"STOP_SLOT_CONTROL: {error}")

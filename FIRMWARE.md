# Echo Plus 2 firmware update details

This procedure covers an Echo Plus 2 (`lidar`) whose original eMMC still
reaches BootROM. It uses that Echo's own, verified recovery capture. It does not
provision a replacement eMMC or RPMB, and it does not install a new preloader.
The 8888N OTA and root profile were tested on the project device as of
2026-12-29. Updating can avoid deriving offsets for an older firmware, but
the OTA does not replace the preloader and may activate slot B. Run `dump`
afterward: it must identify an exact supported profile before rooting.

The December 2026 recovery showed that a valid `/cache` ext4 filesystem is
essential. A zeroed cache partition prevented the Echo from reaching Android;
creating an empty ext4 filesystem fixed that boot failure. Simply erasing
`cache` leaves it unmountable.

## First decide which case you have

| Your situation | Next step |
| --- | --- |
| Original eMMC reaches BootROM; GPT is readable | Follow the capture, plan and apply steps below. |
| You already have a verified full dump, SRAM preloader and MEID hash from **this** Echo | Skip capture and pass `--dump /path/to/full-dump` to plan and apply. Provide the preloader and MEID hash to `apply` if they are not in private state. |
| The eMMC is new or completely blank, or you have no owner capture | Stop. This workflow cannot reconstruct device-specific BOOT1/BOOT2 and RPMB state. |

`capture` is a small owner-specific safety record, not an 8 GB backup. The
`plan` reads only local files; it does not download the OTA, contact the Echo
or write eMMC. Only `apply` writes to the Echo.

## Inputs

- A capture from `update-firmware capture`. An older full eMMC dump with
  `identity.json` and SHA256 chunk sidecars is also accepted.
- A local full Amazon `lidar` OTA file. For `NS65751-8888N`, the CLI checks
  its SHA256 against the project pin. For an unlisted OTA, provide its path
  and an independently obtained SHA256.
- `preloader-from-sram.bin` and the target MEID SHA256 obtained during that
  owner's BootROM capture.
- `mtkclient` and the checked loader/payload already used by `capture.py`.

Keep a second copy of the complete capture directory somewhere safe. Captures
contain device identifiers and firmware bytes; do not publish them.

## 1. Capture the current device

Set up the pinned MTKClient as described in the main README. Connect the
Echo's USB data wires to the host. From the repository root, run:

```sh
python3 echo_plus2.py update-firmware capture
```

Wait for `WAIT_FOR_BOOTROM`, hold **Action**, then reconnect power. Release
Action after `RELEASE_ACTION_NOW`. The command reads the preloader, both GPT
copies, misc, and both LK and boot slots into the ignored private directory
`local/device/recovery-capture`. It does **not** read all 8 GB or modify eMMC.
Wait for `FIRMWARE_CAPTURE_READY` before proceeding.
The capture report records the eMMC CID and a hash of the device MEID, so a
later flash can refuse another Echo. Capture while the GPT is still valid;
this command cannot invent a missing partition table.

The capture does not include personal data or a full backup of `userdata`.
If the goal is replacement of a completely dead eMMC, a full owner dump,
BOOT1/BOOT2 and RPMB provisioning need additional work.

## 2. Choose a firmware version

`--release NS65751-8888N` is this project's alias for a pinned, public
Amazon full OTA. The alias and its download URL/SHA256 are listed in
[`src/bootstrap/ota.py`](src/bootstrap/ota.py). It is not a value read from
the Echo. The file is available as an [8888 full OTA download](https://d1s31zyz7dcc2d.cloudfront.net/2026/11/25/3228223f-36ee-4109-9c14-26c2fdd7332b/update-kindle-lidar-NS65751_user_8888_0013759592580.bin);
see also its [FTVDB firmware entry](https://ftvdb.com/echo/firmware/com.amazon.lidar.android.os/270fd597d6f23bc9ad959ff26fe2710f-13759592580-fire-os-6575-1-ns65751-8888-2026-11-25/).
Its pinned SHA256 is `367bfae2c11f0d602847cc2f2d25a631a1aff0f0e06198920b7452a7a4a8ee76`.
Download it yourself with a browser or the command in [README step 0](README.md#0-optional-update-to-the-tested-8888n-firmware).
The CLI never downloads firmware; it checks the local file's SHA256.

For another version, obtain a **full** `lidar` OTA from the firmware catalog,
then run with `--ota /path/to/update.bin --sha256 EXPECTED_SHA256`. Obtain
the hash from a trusted source independent of the downloaded file. A release
can later be added to `KNOWN_RELEASES` in `ota.py` to avoid typing it again.

## 3. Check the offline plan

Run from the repository root on the computer that holds the dump and OTA:

```sh
python3 echo_plus2.py update-firmware plan \
  --release NS65751-8888N --ota local/firmware/update-8888.bin
```

Replace the `--ota` path if you saved the OTA elsewhere. Add
`--dump /path/to/older/full-emmc-readonly` to use an older full dump.

The plan checks the capture hashes (or the relevant full-dump chunk hashes),
both GPT CRCs and their partition layout, the OTA SHA256, `lidar` full-release metadata,
destination extent coverage, and image sizes. It prints the selected version
and exact partition hashes. It performs no device I/O.

## 4. Prepare a fresh cache image if needed

Make this on a Linux host with `mke2fs` if the device's cache superblock is
missing. The exact cache size is checked against the owner's GPT:

```sh
truncate -s 33554432 cache-ext4.img
mke2fs -q -F -t ext4 -b 4096 -I 256 -N 2048 -m 0 \
  -O none,has_journal,ext_attr,resize_inode,filetype,extent,sparse_super,large_file,uninit_bg \
  cache-ext4.img
e2fsck -fn cache-ext4.img
```

## 5. Flash the same eMMC

Keep the capture and OTA on the USB host. Start `apply` while the Echo is off.
At `WAIT_FOR_BOOTROM`, hold Action and reconnect power; release it at
`RELEASE_ACTION_NOW`:

```sh
python3 echo_plus2.py update-firmware apply \
  --release NS65751-8888N \
  --ota local/firmware/update-8888.bin \
  --cache-image cache-ext4.img
```

On a slow USB connection, writing and reading back the roughly 1.3 GB
`system` partition can take an hour or longer. Progress output may pause for
several minutes. Keep power and USB connected until the final success marker.

The normal CLI computes the cache image's SHA256 itself and passes its
private directory and pinned MTKClient to the recovery module. The preloader
and MEID hash default to the files just captured. `--cache-image` may be
omitted when cache already contains a valid ext4 superblock; if the
superblock is missing, `apply` stops before writing until an image is supplied.
When using a legacy full dump without a recent capture, also pass
`--preloader /path/to/preloader-from-sram.bin` and
`--target-meid-sha256 YOUR_CAPTURED_MEID_HASH` if they are not already in
`local/device` private state.

The command refuses another CID, another backup GPT, an undecodable slot
record, or an incompatible cache image before writing. It restores only the
first 34 sectors of the primary GPT if they differ from the dump, writes
`lk`, `boot`, `system`, and the matching `tee` to the inactive slot, verifies
each partition, repairs cache only when its ext4 superblock is missing, then
switches the slot in `misc`. `--no-flip` stages the images without activation.
This writes only the required partition ranges, not the entire 8 GB eMMC.

## 6. Boot and verify

After the command, release Action and cold boot. If the device stops in
Fastboot, `fastboot continue` resumes it. Once Android has started, use the
normal factory-reset buttons if a clean user setup is desired. The tool does
not erase `userdata` or `persist`.
The successful write ends with `FIRMWARE_UPDATE_DONE active_slot=...`.

Flashing can leave the Echo unable to boot, especially if power is interrupted
or the stored firmware and partition layout do not work together. Keep the
owner capture and any full dump safe: losing them can make a later repair
difficult or impossible. Run `plan` and review its output before any flash.
A blank eMMC remains unsupported: BOOT1/BOOT2, RPMB and device-specific
provisioning need separate validation.

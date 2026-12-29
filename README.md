# Echo Plus 2 Root

Root the **Echo Plus (2nd generation), model L9D29R**. The root procedure was tested on `NS6575/8338N` slot A (device software version `13323244164`, possibly shown with leading zeros in the Alexa app) and `NS65751/8888N` slot A. As of **2026-12-29**, 8888N was the newest release tested on this project device. Exact-image paths for `NS6536/2509N`, `NS6541/2965N` and `NS65741/8149N` are prepared for a first device test. Other releases need their own verified image hashes and patch offsets before the root stages can run. The first stage uses [MTKClient](https://github.com/bkerler/mtkclient)'s Kamakiri or Kamakiri2 BootROM path to start a temporary recovery from RAM. The second installs an app that uses the Binder use-after-free bug **[CVE-2019-2215](https://projectzero.google/2019/11/bad-binder-android-in-wild-exploit.html)** to regain root after an ordinary cold boot. Amazon's signed kernel still boots. This does not install a custom ROM.

**Rooting and wiring can cause data loss or device damage. Proceed at your own risk.** The BootROM entry point is fixed in the chip, but a firmware update can change the preloader, boot images or kernel enough to break this project's RAM handoff or persistent root. If the device still reaches BootROM, the ROM entry point remains available for further research; a working root path is not guaranteed. A factory reset cannot repair damaged firmware or hardware.

The guide starts with an optional firmware update, then covers **get root once**, **keep root**, and optionally **use root** for a custom voice assistant. I directed this research with Codex (GPT-6 Sol), which wrote much of the device-specific code. The [write-up](https://blog.tripton.dev/rooting-an-echo-plus-2-with-ai/) tells that story and explains the exploits. A [short video](https://youtube.com/shorts/v-o031CwLJI) shows the finished voice assistant in use.

## Connect the Echo

To use the BootROM exploit, you need a USB data connection to the Echo. Check **Model No. L9D29R** on its underside first. The six contacts are accessible without opening the case. In the image, `TM4` is USB D+ (green USB wire), `TM5` is USB D− (white USB wire), and `TM37` is ground (blue wire). I soldered wires for a stable connection while investigating the device. Pogo pins can reach the same contacts from outside. Power the Echo with its own supply. Leave the USB red power wire disconnected.

![External USB contacts and matching board pads](physical-access.png)

EchoMuseProject shared a [printable programming dock](https://makerworld.com/en/models/3614602-echo-plus-gen-2-programming-dock#profileId-4142861) that holds pogo pins against these contacts without soldering to the Echo. I have not tested that dock. Check its fit and the contact mapping before connecting USB.

Connect these contacts to your computer with USB data. Keep the Echo's power supply within reach for the BootROM steps below.

## Prepare the computer

I tested the full host workflow on macOS, and the `dump` and `boot` USB stages on Arch Linux ARM in a UTM VM. MTKClient implements Kamakiri and Kamakiri2 as separate BootROM exploit paths. The older Kamakiri USB request failed under Linux usbfs in my tests. Kamakiri2 uses different USB transfers and loaded the same Stage 1 payload. A contributor completed a native Linux x86-64 run with the official LLVM 23.1.3 release build through `dump`, `boot`, `persist`, `verify`, and `configure`.

Install Python 3.11 or newer to run this guide, [uv](https://docs.astral.sh/uv/getting-started/installation/), Git, JDK (`javac` and `keytool`), `zip`, Android SDK Platform 36, Build Tools 36.0.0, NDK 28.2.13676358, Platform Tools, and LLVM Clang/LLD/llvm-objcopy **23.1.x**. Set `ANDROID_SDK_ROOT` if the SDK is outside its usual location.

Clone the repository and enter it:

```sh
git clone https://github.com/Tripton/echo-plus-2-root.git
cd echo-plus-2-root
git switch fw-8888
```

Check out `fw-8888` while following this draft branch; the default `main`
branch does not yet contain its 8888 recovery commands.

Fetch the exact MTKClient revision. MTKClient uses a separate Python 3.14 environment, which `uv` creates inside the repository's ignored `local/` directory. `uv` downloads Python 3.14 if needed.

```sh
# 1. Download MTKClient and select the revision used for this project.
mkdir -p local/tools
git clone --filter=blob:none https://github.com/bkerler/mtkclient.git local/tools/mtkclient
git -C local/tools/mtkclient checkout 7cb40e727727dfe3faa065eefb29b16ed29bbdf1

# 2. Create MTKClient's environment and install its Python dependencies.
uv venv --python 3.14 local/tools/mtkclient/.venv
uv pip install --python local/tools/mtkclient/.venv/bin/python -r local/tools/mtkclient/requirements.txt

# 3. Verify the pinned tools. This does not access the Echo.
python3 echo_plus2.py check
```

If you already prepared MTKClient, run only `check`. The guide will store device dumps and build results under `local/` as well. Keep it when backing up the project: it will later contain signing keys.

On Linux, install udev permission rules before the first `dump`. The first rule grants access to the MediaTek BootROM USB device; the second makes the temporary recovery's serial port writable for `persist` and keeps ModemManager away from it:

```sh
sudo cp local/tools/mtkclient/Setup/Linux/52-mtk.rules /etc/udev/rules.d/
echo 'SUBSYSTEM=="tty", ATTRS{idVendor}=="0e8d", ATTRS{idProduct}=="2007", MODE="0660", TAG+="uaccess", ENV{ID_MM_DEVICE_IGNORE}="1"' \
  | sudo tee /etc/udev/rules.d/53-mtk-tty.rules
sudo udevadm control --reload-rules
sudo udevadm trigger
```

## 0. Optional: update to the tested 8888N firmware

If your Echo already has an exact supported firmware image, skip to step 1.
If it runs another version, updating to `NS65751/8888N` can save you from
finding patch offsets for that older firmware: the project's 8888N offsets
are already known. After the update, `dump` checks whether your device really
matches that exact profile before rooting. This update needs the original
eMMC with a readable partition table and a USB BootROM connection.

First, capture this Echo's own boot data. With USB data connected and Echo
power disconnected, run:

```sh
python3 echo_plus2.py update-firmware capture
```

At `WAIT_FOR_BOOTROM`, hold Action and reconnect power. Release Action at
`RELEASE_ACTION_NOW`. Wait for `FIRMWARE_CAPTURE_READY`. This saves a small
private capture under `local/device/recovery-capture/`, not an 8 GB dump.
Keep a copy of the **whole directory** somewhere safe before continuing. It
contains device identifiers and firmware data, so do not publish it or commit
it to Git. It is not a backup of your personal `userdata`.

Get the [NS65751/8888N firmware](https://ftvdb.com/echo/firmware/com.amazon.lidar.android.os/270fd597d6f23bc9ad959ff26fe2710f-13759592580-fire-os-6575-1-ns65751-8888-2026-11-25/)
and save its [full OTA file](https://d1s31zyz7dcc2d.cloudfront.net/2026/11/25/3228223f-36ee-4109-9c14-26c2fdd7332b/update-kindle-lidar-NS65751_user_8888_0013759592580.bin)
as `local/firmware/update-8888.bin`. For example:

```sh
mkdir -p local/firmware
curl -fL -o local/firmware/update-8888.bin \
  'https://d1s31zyz7dcc2d.cloudfront.net/2026/11/25/3228223f-36ee-4109-9c14-26c2fdd7332b/update-kindle-lidar-NS65751_user_8888_0013759592580.bin'
```

If you save it elsewhere, use that path with `--ota` below.

Next, check the plan on your computer. The CLI reads **only that local OTA
file**, verifies its pinned SHA256, and checks the capture and GPT layout.
This command does not access the network or write to the Echo:

```sh
python3 echo_plus2.py update-firmware plan \
  --release NS65751-8888N --ota local/firmware/update-8888.bin
```

Check that it reports `NS65751/8888` and finishes without an error. Then
make sure you have copied `local/device/recovery-capture/` to a safe place.
Flashing can leave the Echo unable to boot if a write is interrupted or the
stored firmware and partition layout do not work together. Losing this Echo's
capture can make a later repair much harder. Disconnect Echo power and start
the update:

```sh
python3 echo_plus2.py update-firmware apply \
  --release NS65751-8888N --ota local/firmware/update-8888.bin
```

Repeat the Action-and-power sequence when prompted. Allow an hour or longer
on a slow USB connection: the large `system` partition is written and read
back, and progress messages can be several minutes apart. Keep power and USB
connected even during quiet periods. Wait for
`FIRMWARE_UPDATE_DONE active_slot=...`. The command writes and verifies the
inactive slot, then activates it; it does not overwrite the whole eMMC or
erase `userdata`. Release Action and cold boot. If the device stops in
Fastboot, use `fastboot continue`. Once Android boots, proceed to step 1 and
run `dump` against the **new** active firmware and slot.

The 8888N root path has been device-tested only on slot A; this update may
activate slot B.
The update does not replace the preloader, so a different preloader can also
fail the guarded BootROM checks.

An ordinary Alexa update has not been tested for this guide. It may install
a newer build whose boot images or kernel no longer match the root patches.
The BootROM entry point remains in ROM, but a working root path is not
guaranteed after an untested update.

### If step 0 stops

- **Missing `/cache` filesystem:** `apply` stops before writing if it cannot
  find an ext4 superblock. On a Linux host with `mke2fs`, create an empty
  32 MiB cache image, then repeat `apply` with `--cache-image cache-ext4.img`:

  ```sh
  truncate -s 33554432 cache-ext4.img
  mke2fs -q -F -t ext4 -b 4096 -I 256 -N 2048 -m 0 \
    -O none,has_journal,ext_attr,resize_inode,filetype,extent,sparse_super,large_file,uninit_bg \
    cache-ext4.img
  e2fsck -fn cache-ext4.img
  ```

  The CLI checks the image size against your Echo's GPT. Do not simply erase
  `/cache`; it needs a valid filesystem.
- **Existing full eMMC dump:** You can use `--dump /path/to/owner-dump` with
  `plan` and `apply` instead of a new capture. The dump must belong to this
  Echo and contain `identity.json` and SHA256 chunk sidecars. For `apply`,
  also provide `--preloader /path/to/preloader-from-sram.bin` and
  `--target-meid-sha256 YOUR_CAPTURED_MEID_HASH` if they are not saved in
  `local/device/`.
- **Another firmware version:** Supply its full `lidar` OTA with
  `--ota /path/to/update.bin --sha256 EXPECTED_SHA256`. Obtain the hash
  independently of that downloaded file. A successful flash does not add
  the version's root patch offsets to this project.
- **New or blank eMMC:** This workflow does not provision BOOT1/BOOT2 or RPMB
  and cannot reconstruct those device-specific contents from the OTA.

## 1. Get temporary root

Connect USB data and disconnect the Echo's power. Then run:

```sh
python3 echo_plus2.py dump
```

Keep USB data connected. **Wait until the device search begins.** Then hold **Action** (the button marked with a dot) while supplying power to the Echo. Release it when BootROM is detected. You do not need to hold it during the long capture output.

The command reads the preloader, partition table, and active boot images needed for the next step from your Echo. It checks each image and builds the RAM image. This captures only the files needed for the guide, not a full eMMC backup. The command reads eMMC without changing it. It does **not** start Android or provide ADB yet.

The RAM stage reads the active A/B slot and matches its preloader, LK, and boot image to an exact firmware profile. The slot selects the partitions. The image contents select the patch offsets. `NS6536/2509N`, `NS6541/2965N` and `NS65741/8149N` pass offline build checks for either slot, but still need a device boot test. `NS65751/8888N` completed a RAM boot and root ADB check in slot A; slot B still needs a device test. Use the same `boot` command below for each supported profile. If the active slot changes after `dump`, run `dump` again before `boot`.

**If your firmware is not recognized:**

`dump` stops before building a RAM image and keeps the files it managed to read. To collect both boot slots for analysis, run:

```sh
python3 echo_plus2.py diagnose
```

Use the same power and Action-button sequence as for `dump`. `diagnose` saves a checked preloader in `local/device/diagnostic-*/`. If the hardware and partition checks pass, it also reads the LK and boot images from both slots. It only reads the device. These files can be used to work out firmware-specific offsets, but that takes manual reverse engineering. There is no RAM image for that firmware until a matching profile is added. If you get stuck, [open an issue](https://github.com/Tripton/echo-plus-2-root/issues) with your software version and I'll help investigate.

To start the temporary root with the prepared RAM image, disconnect power again, keep USB data connected, and run:

```sh
python3 echo_plus2.py boot
```
Again, wait until the device search begins, hold Action while reconnecting power, and release it after initial exploitation. You can inspect the temporary root ADB session now:

```sh
adb -d shell id
adb -d shell
```

Keep the Echo powered on for stage 2. This temporary access disappears at the next normal boot.

## 2. Keep root after a cold boot

**Cold-boot root was verified on `NS6575/8338N` slot A and `NS65751/8888N` slot A.** For `NS6536/2509N`, `NS6541/2965N`, `NS65741/8149N`, or another slot, the installer and kernel targets pass offline checks but have not been run on a device. The installer reads that device's stock system files and checks its build identity, running kernel address, and USB script layout before writing `/data`. A successful experimental RAM boot is not proof of cold-boot root.

To keep root after a normal boot, you need to install the second stage app. It uses CVE-2019-2215 to regain root after a cold boot.
We use the temporary root session from the previous stage to install a signed app that runs at boot.

This stage also needs your computer's ADB key pair at `~/.android/adbkey` and `~/.android/adbkey.pub`. If neither file exists, create the pair before continuing:

```sh
mkdir -p ~/.android
adb keygen ~/.android/adbkey
adb kill-server
```

Keep the private key. If only one file exists, restore its matching pair instead of generating a new one.

To install the app, run:
```sh
python3 echo_plus2.py persist
```

For another exact image or slot, use the same `persist` command after `boot`. The installer checks the captured image, stock files, system fingerprint, and selected slot before installation. On later boots, the app checks the firmware fingerprint and, for the new profiles, the kernel version before attempting root. If a check fails, inspect the private captures before retrying. Do not substitute offsets from a nearby firmware build.

The first start after a factory reset can take several minutes. Wait for `INSTALL_READY_FOR_COLD_BOOT` before continuing. Keep a backup of `local/device/apk-signing.jks` and `local/device/apk-signing-password.txt`. This installation generates its own signing key; you need the same key to install a later app update without uninstalling it.

When the guide prints `INSTALL_READY_FOR_COLD_BOOT`, disconnect and reconnect the Echo's power **without holding any button** (i.e. normal cold boot). Leave USB data connected and verify the new boot:

```sh
python3 echo_plus2.py verify
```

`verify` checks the new boot's identity and root access, copies a root client to `/data/local/tmp/`, and prints `COLD_BOOT_ROOT_OBSERVED` only when those checks pass. The normal ADB shell has Android's `shell` identity. The copied root client lets you run a command with UID 0:

```sh
adb -d shell /data/local/tmp/lidar-root-client id
```

On my unit, root was available about 1.5 minutes after a software reboot. SELinux remains globally Permissive after the exploit. A firmware update can patch this kernel bug or invalidate the exact-image RAM patches. The BootROM exploit entry point remains in ROM, but restoring temporary root after such an update may require new firmware analysis and a physical USB connection.

The original app allowed only one boot attempt. A stalled boot used it up and left the Echo offline. The app now tries once per boot for up to ten boots, resetting the counter after root succeeds. It cannot restart a hung device on its own.

## 3. Use root (optional)

Root is just the entry point for your own applications.
In my case I wanted a robust local voice assistant. The Echo's microphone and speaker are excellent, but Alexa is not required. The next section explains how to connect WiFi and optionally install Kiosk Satellite for a local voice assistant.

The guided WiFi gate, Amazon lockdown, and Kiosk setup below were tested on `NS6575/8338N` slot A and `NS65751/8888N` slot A. The other exact-image profiles are currently limited to the root stages above.

### Customize WiFi and Kiosk Satellite

The kernel bug is patchable, so an automatic update could remove cold-boot root. The Echo therefore starts with WiFi off. Once the installed app regains root, the helper installs IPv4 and IPv6 output filters and brings WiFi online. Local network traffic is allowed. If Kiosk is installed, its remote administration port `2324` and ESPHome API port `6053` are opened to the Echo's private WiFi subnet. You can also install Kiosk Satellite as a local voice assistant.

Edit the commented [config.example.toml](config.example.toml) to choose your WiFi network, Kiosk installation, authenticated WiFi ADB, and Amazon lockdown. Copy it to `local/config.toml` first. Nothing is applied until you run `configure`.

With the Echo connected over USB and `COLD_BOOT_ROOT_OBSERVED` confirmed, run:

```sh
cp config.example.toml local/config.toml
chmod 600 local/config.toml
nano local/config.toml
```

Check the config offline:

```sh
python3 echo_plus2.py configure --check
```

> **Read `amazon.lockdown` before applying the config.** Its default is `true` for a device dedicated to a local voice assistant. It removes Alexa Speech for user 0, disables the OTA and Alexa setup apps for user 0, and stops `update_engine`, `ahe`, and `amazonfiled` after root on each boot. Other Amazon packages remain on the system partition, while the gate blocks their ordinary WAN access. This intentionally breaks stock Alexa. To return through the supported steps in this guide, plan on a factory reset and a new Alexa setup. Set `amazon.lockdown = false` to retain the stock packages and services, though the WiFi gate still restricts their WAN access.

With USB connected and `COLD_BOOT_ROOT_OBSERVED` already confirmed, run:

```sh
python3 echo_plus2.py configure --config local/config.toml
```

This command first reboots normally to renew the short-lived local root session, then stages the WiFi profile while the Echo is offline. It applies your Kiosk and Amazon choices, checks that the boot budget, WiFi preference, and package changes are saved, and reboots again to verify the result.
When Kiosk is selected, the command starts it once and prints `KIOSK_SETUP_READY` with a browser address forwarded through USB. Keep USB connected for this initial setup. After a successful gated boot, open `http://<Echo-WiFi-IP>:2324/` from the same private WiFi subnet. Set a Kiosk admin password before using the page over WiFi.

When WiFi ADB is enabled, the command prints the reconnect and shell commands for this Echo's IP address. To inspect the current boot again, run `python3 echo_plus2.py gate-status` (add `--config` if needed). Enter Kiosk's Home Assistant account and voice settings on its setup page.

The setup command expects a clean, unconfigured WiFi profile and no earlier gate policy. If it stops after a partial step, keep USB connected and inspect the saved `local/device/` backup before retrying. Do not rerun `configure` blindly.

### Add a voice assistant (if Kiosk is installed)

Open the `http://127.0.0.1:...` address printed by `KIOSK_SETUP_READY` in a browser on the connected computer. Kiosk Satellite runs headless on the Plus 2, so the setup wizard is in that browser. Set an admin password, enter your Home Assistant address and a long-lived access token from **Home Assistant Profile → Security**, and enable Voice Satellite with your preferred wake word and voice pipeline. Enable **Start on boot** in Kiosk's settings; the headless wizard does not set it automatically. In Kiosk's **Settings → ESPHome**, enable ESPHome and keep its standard API port **6053**. Add the discovered device in **Home Assistant → Settings → Devices & services** using the encryption key Kiosk shows. If Home Assistant still has an ESPHome entry from an earlier Kiosk installation, use its name-conflict **Migrate** option to retain existing entities while updating the port and key. The [Kiosk headless guide](https://github.com/jxlarrea/kiosk-satellite/blob/main/docs/echo-dot.md) explains the same browser workflow.

For a local voice stack that exposes an OpenAI-compatible Realtime WebSocket,
choose **OpenAI Realtime** as Kiosk's voice pipeline and enter that server's
`ws://<host>:<port>/v1/realtime` endpoint, model alias and API key in Kiosk's
Realtime settings. For example, a local Speaches gateway can route the model
alias to a Hermes voice router, with local STT and TTS behind it. The pipeline
name describes the WebSocket protocol; the configured server determines where
audio and requests go. Keep the key in Kiosk's private settings, never in this
repository. Confirm the gateway is healthy before switching the active voice
pipeline, then test a spoken wake word and response on the Echo.

Before completing Kiosk's wizard, its boot receiver may leave the app idle. Finish the setup before relying on it as a voice satellite after a restart.

On the tested `8888N` Echo, the system clock fell back to an old date after a power cycle. Android's automatic-time setting did not correct it. The local Home Assistant connection worked over HTTP, but HTTPS services may need a separate time-sync solution.

A community member reported a working clock fix on two `8338N` units in
[issue #2](https://github.com/Tripton/echo-plus-2-root/issues/2): disable
Android's captive-portal check with
`adb shell settings put global captive_portal_mode 0`, and map
`ntp-g7g.amazon.com` and `kindle-time.amazon.com` in local DNS to a LAN host
serving NTP (UDP 123) and HTTP (port 80). This lets Fire OS's TimeService
update `persist.sys.saved_time`. This setup has not yet been tested on the
project's 8888N device.

If `configure` stopped after `GATE_STAGE_READY`, do not rerun it on the partly configured device. Check the gate with `python3 echo_plus2.py gate-status --config local/config.toml` while the current boot's short Root window is open (use your own config path if different). If that window has closed, the status command cannot confirm Root again until the next ordinary boot. Kiosk's setup page can still be opened without Root:

```sh
python3 echo_plus2.py kiosk-setup
```

This checks the USB identity, grants Kiosk's microphone permission, starts the installed app, and prints a local browser address. It does not change the WiFi gate or reboot the Echo.

When `kiosk.install = true`, `configure` also installs two fixed-purpose workers. One restores the installed Kiosk package's microphone permission if Android revokes it. The other reads Action and Mute from the Plus 2's input devices and sends those events only to a local Kiosk plugin. The workers are checked against hashes embedded in the root helper and start after root on each boot. Kiosk itself is not pinned to an APK version or archive hash.

Build and install the [ASR microphone plugin](integrations/asr-mic/README.md) first if you want the native beam direction. It selects the stock source-6 audio path for Kiosk's recorder and verifies that source after reopening the microphone. Then install the [Voice LED plugin](integrations/voice-led/README.md) for listening, mute, volume and beam-direction light patterns, and the [Buttons plugin](integrations/buttons/README.md) for Action and Mute. The optional [Temperature plugin](integrations/temperature/README.md) publishes the stock ambient-temperature estimate to Kiosk and Home Assistant. Install each ZIP in Kiosk's **Settings → Plugin Manager → Developer Tools → Install from ZIP** and enable it there. The installer places the device-side button worker, but the buttons only affect Kiosk after you enable the plugin.

On the tested `8888N` slot A with Kiosk Satellite `2026.12.44`, all four plugins remained enabled after a cold boot. The ASR plugin reported source 6 active, and Home Assistant received beam-index and temperature entities. The device owner also confirmed that a spoken wake word worked after setup.

Kiosk may still warn that its **Hardware buttons** accessibility service is missing. The Echo Buttons plugin uses the separate root button bridge instead. If Action and Mute work through that plugin, leave the accessibility service off to avoid duplicate key events. The installer grants Kiosk's microphone permission. For other optional features, check Kiosk's **Device → Permissions Manager** and grant only the permissions those features need.

### Optional: update Kiosk Satellite without a screen

This is only needed if you want to update Kiosk Satellite from its web interface. It is not part of the root or voice setup. On the Plus 2's Android 7.1.2, Kiosk normally needs an on-device confirmation to install an update. Its [optional update helper](https://github.com/jxlarrea/kiosk-satellite/blob/main/docs/updates.md#optional-update-helper) removes that prompt. With authenticated WiFi ADB connected, replace `192.168.1.42` below with the Echo's current IP address:

```sh
adb connect 192.168.1.42:5555
adb -s 192.168.1.42:5555 shell 'content read --uri content://me.jxl.kiosk_satellite.update-helper/start | sh'
```

Wait for `Kiosk Satellite update helper started`, then check **Device → Optional update helper** in Kiosk's web interface. It should report **Ready**. Use Kiosk's own **Install** button for the available release. Kiosk downloads the APK and performs the update. On the tested Plus 2, this updated Kiosk Satellite from 2026.11.5 to 2026.11.7 without a physical confirmation. The existing Home Assistant connection and Echo plugins were still present afterward, and the voice assistant answered again.

The helper survives a Kiosk app restart and self-update, but stops when the Echo reboots. Run the second command again before the next app update after a device reboot.

## Community work and remaining cases (2026-12-29)

The merged [Linux LLVM support PR #1](https://github.com/Tripton/echo-plus-2-root/pull/1)
is inherited from `main`. TRusselo's commits from the open
[volume-buttons PR #3](https://github.com/Tripton/echo-plus-2-root/pull/3)
were merged into `fw-8888` with their original authorship and pass its Java
test; the PR against `main` remains open.

| Report | Status in this branch |
| --- | --- |
| [#2 Volume buttons and mute state](https://github.com/Tripton/echo-plus-2-root/issues/2) | Volume-button code from PR #3 is included. The reported mute-state-after-boot problem is not confirmed fixed. The community clock workaround is documented above. |
| [#4 Different preloader and damaged boot image](https://github.com/Tripton/echo-plus-2-root/issues/4) | An `NS6536/2509N` exact-image profile exists, but the reporter's boot image does not match it. Their device recovery is not verified by this branch. |
| [#5 Clean OS partition dumps](https://github.com/Tripton/echo-plus-2-root/issues/5) | No donor dumps are published here. The owner-capture plus official-OTA workflow is an alternative for a readable original eMMC. |
| [#6 March 2022 mixed firmware](https://github.com/Tripton/echo-plus-2-root/issues/6) | Still lacks an exact tested profile for the reported mixed images. Successful root on another unit in the thread does not establish support for this image set. |
| [#7 New firmware / failed RAM handoff](https://github.com/Tripton/echo-plus-2-root/issues/7) | 8888N slot A is tested on the project device. The reporter's separate RAM handoff failure remains unverified. |
| [#9 Speaker pop after playback](https://github.com/Tripton/echo-plus-2-root/issues/9) | Diagnosis is documented in the issue; no fix has been added or tested here. |

## Project layout

| Path | Role |
| --- | --- |
| `echo_plus2.py`, `configure_gate.py` | Guided root and optional WiFi gate commands |
| `config.example.toml` | Private WiFi, Kiosk APK, and network ADB settings template |
| `src/bootstrap/` | Firmware capture and temporary RAM root |
| `src/bootstrap/stock-transition/` | Return to signed Android and app installation |
| `src/persistence/` | Binder exploit app and root helper |
| `integrations/` | Optional Kiosk Satellite plugins for microphone, LEDs, buttons and temperature |

MTKClient credits xyzz for Kamakiri. Maddie Stone and Jann Horn analyzed the Binder bug in [Google Project Zero's write-up](https://projectzero.google/2019/11/bad-binder-android-in-wild-exploit.html). Project-authored source is licensed under [Apache-2.0](LICENSE).

See the [changelog](CHANGELOG.md) for tested integration updates.

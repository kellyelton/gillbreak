# Persistence notes

GILLBREAK currently provides a **temporary root** that lives in kernel memory until reboot. `--ensure-root` is an idempotency helper for one boot, not persistence across reboots.

## Why there is no simple `--persist` flag yet

The Pixel 2 bootloader is locked and Verified Boot is green/locked. The stock kernel, `boot` ramdisk, `vbmeta`, and system partitions are signature-verified. A cleanup reboot restores all of these, so writing a modified `boot.img` from the runtime root is rejected by the locked bootloader.

On this stock Android 11 build, `/data` is not an auto-executed init/script location. Init imports `.rc` files from verified `/system`/`/vendor` locations, not arbitrary user-writable paths. There is no supported "run this binary at boot from `/data`" hook.

## Practical options

### 1. Host-side auto re-root (works today, no device modification)

Keep USB/adb attached and re-run:

```bash
node gillbreak.js -y --serial <serial> --ensure-root --json
```

The script can be placed in a host watcher/loop that invokes it after a reboot or reconnect. This survives reboots from the user's perspective only while the host and USB link are available; it does not persist if the phone boots standalone.

### 2. Boot-time app/service re-exploit (possible research, not shipped)

In theory, a `BOOT_COMPLETED` app could re-run the exploit at boot and leave a root helper running:

- It would need to execute native exploit code under app-domain SELinux (or arrange shell domain), and obtain the KASLR slide (tracefs permissions/KASLR leak access may differ for app domains).
- Android LMK/force-stop could kill the app or helper processes that hold the forged `struct pid` / blocked `sendmsg` control buffer, destabilizing the kernel.
- A boot loop or panic would require recovery/adb intervention.

Because of those failure modes, GILLBREAK does not expose a misleading `--persist` flag yet. A boot-app mode should be treated as experimental and tested on a disposable device.

### 3. Locked-bootloader persistence via boot/init modification

Only possible with a bootloader exploit/EDL flow or a signed-image bypass. Without unlocking the bootloader, normal flashing of modified `boot`/`vbmeta` is rejected. EDL/firehose flashing with a compatible signed loader is device-specific and carries brick/data-loss risk.

### 4. Proper permanent root

If the bootloader can be unlocked (requires OEM unlock ability / a bootloader exploit; unlocking normally wipes data):

- Flash a Magisk-patched stock Android 11 `boot.img`, or
- Flash a custom ROM/kernel with built-in persist root.

That path is outside GILLBREAK's runtime-only exploit.

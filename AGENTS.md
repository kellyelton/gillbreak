# GILLBREAK agent guide

Use this file when you are an automated agent asked to root an attached Pixel 2 (`walleye`) or run a task that needs root on one.

## Device contract

Supported target only:

- Device: `walleye` (Pixel 2), `arm64-v8a`
- Fingerprint: `google/walleye/walleye:11/RP1A.201005.004.A1/6934943:user/release-keys`
- Kernel: `4.4.223-g52750b8f2138-ab6846512`
- Node.js 18+ and `adb` on the host

Do not run on any other build or model. The script refuses mismatches.

## Recommended agent commands

Always prefer `--json`; output is one JSON document on stdout and no ANSI/banner noise.

1. Check readiness without changing the phone:

```bash
node gillbreak.js --check --serial <serial> --json
```

2. Root and keep root active (prompt-free; retry automatically on missed race attempts):

```bash
node gillbreak.js -y --serial <serial> --json
```

3. Root if needed, then run a root command in one step:

```bash
node gillbreak.js -y --serial <serial> --ensure-root --command "<shell command>" --json
```

`--ensure-root` is idempotent for the current boot: if this boot is already rooted by GILLBREAK, it verifies `uid=0`/SELinux and runs the command without re-running the race. It does **not** survive a reboot.

For raw command output with no UI, use `--quiet` instead of `--json`:

```bash
node gillbreak.js -y --serial <serial> --ensure-root --command "id" --quiet
```

When multiple devices are attached, always pass `--serial`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Ready / rooted / command succeeded |
| `1` | Host error: adb missing, adb error, or `--json` root without `-y` |
| `2` | Readiness failure: target mismatch, needs update, clean-boot required, unauthorized/no device |
| `3` | KASLR leak failed |
| `4` | Exploit or root verification failed |
| `5` | Race timeout or device transport lost |
| other `1-125` | `--command` exited non-zero; that status is propagated |

## JSON fields

Inspect these first:

- `ok` — boolean overall success
- `status` — `ready`, `already_rooted`, `rooted`, `command_failed`, `needs_update`, `needs_clean_boot`, `unsupported_device`, `no_device`, `adb_missing`, etc.
- `exitCode` — same as process exit code
- `device` — serial, model, device, fingerprint, kernel, battery, screen lock
- `events` — ordered checklist steps/boxes
- `upgradeGuide` — upgrade instructions when `status` is `needs_update`
- `root` — root command and keep-alive warning
- `command` — when `--command` was used: `command`, `exitCode`, `stdout`, `stderr`, `ok`
- `error` — concise failure reason

## Decision rules for agents

1. **Target mismatch / `needs_update`:** Present the `upgradeGuide` to the user. Do not attempt to flash or wipe anything. A signed OTA sideload can update a locked bootloader; a factory image requires an unlocked bootloader and wipes data.
2. **`needs_clean_boot`:** Tell the user to reboot the phone, reconnect USB, and retry. Do not kill parked `gillbreak_root` processes manually.
3. **`adb_missing` / `no_device` / `unauthorized`:** Relay the platform hints from `events` to the user; ask them to enable USB debugging / accept the authorization prompt.
4. **`confirmation_required`:** `--json` requires `-y` to perform the root. Use `--check` first, then pass `-y` only when the user asked you to root.
5. **`leak_failed`:** Ensure the screen is awake, verify build/kernel still match, reboot and retry once.
6. **`command_failed`:** Root succeeded, but the command returned non-zero; inspect `command.exitCode`, `command.stderr`, and do not assume failure of the root patch.
7. **After root:** Keep the parked `gillbreak_root` process and its helper children alive while root is needed. Never kill them; the safe cleanup is a reboot after the task is complete (only if authorized).
8. **Temporary root:** Reboot returns the device to stock kernel state. Use `--ensure-root` for repeated calls in the same boot; after a reboot, run the script again (the race is probabilistic, so allow retries).
9. **Secrets:** Use `--command` to perform file work on-device, and pull files with `adb pull`. Do not print file contents unless the user asked for them.

## Example extraction workflow

```bash
# verify target
node gillbreak.js --check --serial <serial> --json

# root and copy on-device data with the root shell
node gillbreak.js -y --serial <serial> --ensure-root \
  --command "cp -a /data/data/<package> /data/local/tmp/<name> && chmod -R a+rX /data/local/tmp/<name>" \
  --json

# pull without streaming contents through stdout
adb -s <serial> pull /data/local/tmp/<name> ./<name>

# clean up when the user is done (reboot restores stock behavior)
adb -s <serial> reboot
```

Do not read secret files into agent context unless explicitly requested by the user.

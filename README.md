```text
  ____ _ _ _     ____  ____  _____    _    _  __
 / ___(_) | |   | __ )|  _ \| ____|  / \  | |/ /
| |  _| | | |   |  _ \| |_) |  _|   / _ \ | ' /
| |_| | | | |___| |_) |  _ <| |___ / ___ \| . \
 \____|_|_|_____|____/|_| \_\_____/_/   \_\_|\_\
```

# GILLBREAK

Temporary kernel root for the **Google Pixel 2 (`walleye`)** on its final stock Android 11 build.

> **Author:** Kelly Elton  
> **Codename:** GILLBREAK  
> **CVE:** CVE-2020-29661  
> **Target:** `google/walleye/walleye:11/RP1A.201005.004.A1/6934943:user/release-keys`  
> **Kernel:** `4.4.223-g52750b8f2138-ab6846512`

Read the [whitepaper](WHITEPAPER.md) for the full exploit design.

---

## What it does

GILLBREAK is a guided, single-command exploit runner for the Pixel 2.

It will:

1. Run a readiness checklist (host tools, adb link, device identity, exact build, kernel, clean boot state, battery, screen state).
2. Tell you exactly how to fix anything missing — including platform-specific `adb` install commands and how to reach the required final Android 11 build.
3. Upload the payload to `/data/local/tmp`.
4. Leak the current KASLR slide through tracefs.
5. Race CVE-2020-29661 (`TIOCSPGRP` pid UAF), reclaim the freed `struct pid`, and patch kernel memory to gain a root shell.
6. Verify root (`uid=0`, `SELinux enforcing=0`) and show you how to run root commands.

The CLI is styled like an old green-phosphor terminal, with an animated race scanner.

---

## Supported target

Exact stock build only:

| Check | Expected |
| --- | --- |
| Device | `walleye` (Pixel 2) |
| ABI | `arm64-v8a` |
| Android | 11 / SDK 30 |
| Build fingerprint | `google/walleye/walleye:11/RP1A.201005.004.A1/6934943:user/release-keys` |
| Kernel | `4.4.223-g52750b8f2138-ab6846512` |

Other Pixel 2 builds may also be vulnerable to the underlying bug, but this binary has hardcoded stock-kernel symbol addresses and allocation choreography tuned for this exact build. The runner refuses to run if fingerprint or kernel differs.

If your Pixel 2 is not on the final build, run:

```bash
node gillbreak.js --upgrade-help
```

It explains how to update via Settings, signed OTA sideloading (works with a locked bootloader), and the factory-image route.

---

## Requirements

- Node.js 18 or newer
- `adb` / Android Platform Tools
- USB debugging enabled and the phone authorized
- A Pixel 2 on the exact build above, in a clean boot state

The runner checks `adb` and prints platform-specific installation hints if it is missing:

- **Windows:** `winget install --id Google.PlatformTools -e`
- **macOS:** `brew install android-platform-tools`
- **Linux:** `sudo apt install -y adb`, `sudo dnf install -y android-tools`, or `sudo pacman -S --needed android-tools`

The exploit binaries themselves are Android `aarch64` executables bundled in `bin/`, so the host does not need the NDK to run the exploit.

---

## Quick start

Clone the repo, then run the readiness checklist first:

```bash
node gillbreak.js --check
```

When the checklist passes, run interactively:

```bash
node gillbreak.js
```

Or let `-y` run the whole thing without prompts:

```bash
node gillbreak.js -y
```

`-y` still requires every hard readiness check to pass. It only suppresses the final confirmation prompt and retries missed race attempts automatically.

Useful extras:

```bash
node gillbreak.js --upgrade-help       # how to reach the final Android 11 build
node gillbreak.js --serial <serial>    # choose a device when several are attached
node gillbreak.js -y --attempts 10     # allow more automatic race retries
node gillbreak.js --no-color --no-anim # plain terminal output
```

### For agents and single-task automation

```bash
# readiness only, machine-readable
node gillbreak.js --check --serial <serial> --json

# root, then run a command as root in the same step
node gillbreak.js -y --serial <serial> --ensure-root --command "id" --json

# same, but print only the command output
node gillbreak.js -y --serial <serial> --ensure-root --command "id" --quiet
```

- `--json` emits one machine-readable JSON document (no banner/ANSI) with `ok`, `status`, `exitCode`, `device`, `events`, `root`, `command`, and `upgradeGuide` when relevant.
- `--ensure-root` reuses an already-rooted current boot, so repeated tasks do not re-run the race; it is still temporary until reboot.
- `--command "<cmd>"` runs the command through the root shell and propagates its exit code.
- See [AGENTS.md](AGENTS.md) for the agent-facing contract, exit codes, and decision rules.

### Persistence

Root is memory-only until reboot. A real `--persist` flag is not shipped because the locked bootloader/AVB blocks normal boot-image changes and `/data` has no stock boot hook; see [docs/PERSISTENCE.md](docs/PERSISTENCE.md) for the options and tradeoffs.

---

## Readiness checklist

Before touching the device, the runner walks through:

- Host runtime and platform
- `adb` presence and version
- Device transport (attached, authorized, online)
- Device identity: `walleye`, `arm64-v8a`
- Exact final fingerprint
- Exact kernel build
- Clean kernel state: SELinux still enforcing (`1`) and no leftover GILLBREAK processes
- Android boot completed
- Battery level (warning under 20%)
- Screen/lock state (warning only; root works while locked)

If the build or kernel is wrong, it prints the upgrade guide and stops. If the phone is already modified or has stale processes from a previous attempt, it asks for a clean reboot.

No device changes are made during `--check`.

---

## After root

When the exploit completes, the runner verifies root and prints:

```bash
adb -s <serial> shell /data/local/tmp/gillbreak_rootshell 'id'
adb -s <serial> shell /data/local/tmp/gillbreak_rootshell 'exec /system/bin/sh'
```

The first runs a single root command. The second opens an interactive root shell.

### This root is temporary

GILLBREAK modifies kernel memory directly:

- `selinux_enforcing` is set to `0`
- the `capable` security hook is rewired to bypass the normal capability check
- the parked exploit process and its blocked sender children hold the reclaimed heap slot and fake `struct pid`

All of that disappears on reboot.

**Keep the parked `gillbreak_root` process and its helper children alive while you need root.** Do not kill them; closing or freeing the wrong object can destabilize the kernel. Reboot when finished to return to stock behavior.

---

## Files

| Path | Purpose |
| --- | --- |
| `gillbreak.js` | Single guided terminal runner |
| `bin/leakslide` | Prebuilt aarch64 KASLR slide leaker |
| `bin/walleye-root` | Prebuilt aarch64 exploit |
| `bin/rootshell` | Prebuilt aarch64 setuid-0 command helper |
| `src/` | C sources for all three binaries |
| `scripts/build.sh` | POSIX NDK rebuild script |
| `scripts/build.ps1` | Windows NDK rebuild script |
| `WHITEPAPER.md` | Technical explanation of the exploit |
| `AGENTS.md` | Agent workflow, JSON contract, exit codes, and rules |
| `docs/PERSISTENCE.md` | Why root is temporary and persistence options |
| `ACKNOWLEDGEMENTS.md` | Upstream sources, CVE credit, and tooling attribution |
| `LICENSE` | MIT license |

---

## Rebuilding from source

Set `ANDROID_NDK_HOME` (or `ANDROID_NDK_ROOT`) and run:

```bash
# macOS / Linux / WSL
./scripts/build.sh
```

```powershell
# Windows
.\scripts\build.ps1
```

Both scripts compile the three aarch64 Android binaries into `bin/`.

---

## Safety and legal notes

This is a proof-of-concept kernel exploit for a single stock build. It uses a known bug, races kernel reference counting, and deliberately changes security-relevant kernel state.

- Only run it on a device you own or are authorized to test.
- Back up important data first; a mis-timed run can panic and reboot the phone.
- Do not use it on production devices without understanding the risks.
- Root is temporary. Nothing here unlocks the bootloader or persists across reboot.
- The exploit deals with kernel internals and is inherently probabilistic; missed race attempts are normal and the runner retries.

---

## How this was built: AI collaboration, time, and cost

GILLBREAK was directed by Kelly Elton and developed with three concurrent AI-agent sessions in **OpenCode v2.5.1** (`build` agent, provider `nearai`, variant `high`), coordinated through **Orca** terminal panes and orchestration mail:

- **Device/ADB research** — `deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated`
- **Independent analysis/review** — `deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated`
- **Endgame, extraction, and packaging** — `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated`

Snapshot at the end of the exploit and packaging work:

| Metric | Value |
| --- | ---: |
| Project calendar span | 119.2 h (4 d 23 h 13 min) |
| Active agent time (model + tools, concurrent) | ~37.9 h |
| Assistant turns | 2,040 |
| Tool calls | 2,263 (1,907 `shell`) |
| Input / output / reasoning tokens | 17,562,003 / 788,399 / 2,300,638 |
| Cache-read tokens | 865,538,304 (~98% of prompt tokens) |
| Sum of recorded token counters | 886,189,344 |
| Recorded model cost | ~$14.17 |

**Key strategies that made it work:** grounding every claim in kernel source and exact stock symbols, using `SO_PEERCRED` as a heap oracle, stage-gating before destructive writes, parallel adversarial review, calibration probes for allocator behavior, clean reboot discipline, and keeping sensitive Authy file contents out of model context.

See [Section 15 of the whitepaper](WHITEPAPER.md#15-ai-assisted-development-retrospective) for the full breakdown of roles, strategies, failure modes, run time, token counts, and cost.

---

## License and attribution

GILLBREAK is released under the **MIT License** — Copyright (c) 2026 Kelly Elton. See [LICENSE](LICENSE).

Upstream sources, the CVE-2020-29661 credit (Jann Horn / Google Project Zero), the Google Pixel 2 factory image, `vmlinux-to-elf`, and Android NDK/LLVM tooling are credited in [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md). None of those source trees are vendored here; the exploit is an independent MIT-licensed userspace implementation.

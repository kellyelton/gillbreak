# Acknowledgements and upstream sources

GILLBREAK's exploit implementation, runner, build scripts, and whitepaper are original work by **Kelly Elton** and are released under the MIT license in [LICENSE](LICENSE).

The following upstream sources and tools informed or supported the research. None of their source trees are vendored in this repository.

## Linux kernel

- Upstream Linux 4.4 kernel internals and Google's Pixel 2 `walleye` kernel source tree (`android-msm-wahoo-4.4`, `4.4.223-g52750b8f2138-ab6846512`).
- Used as the reference for tty job-control locking, `struct pid` / `struct upid`, pid-namespace resolution, AF_UNIX address and `SO_PEERCRED` handling, `sendmsg` control-buffer allocation, SELinux/LSM hook lists, and capability checks.
- The Linux kernel is licensed under GPL-2.0. GILLBREAK is a separate userspace exploit; no kernel source files are copied into this repository.

## Google Pixel 2 factory image / stock kernel

- Google Pixel 2 (`walleye`) factory image and stock boot image for Android 11 final build `RP1A.201005.004.A1`, kernel `4.4.223-g52750b8f2138-ab6846512`.
- Official factory images: <https://developers.google.com/android/images#walleye>
- The stock kernel image was used to recover the static symbol addresses and structure layouts listed in the whitepaper. The factory image and kernel are not redistributed here; only the resulting symbol addresses are used in the exploit.

## CVE-2020-29661

- Vulnerability discovery credited to **Jann Horn** of Google Project Zero (December 2020).
- Upstream fix: Linux commit `54ffccbf053b` (`tty: fix ->pgrp locking in tiocspgrp()`).
- References:
  - <https://nvd.nist.gov/vuln/detail/CVE-2020-29661>
  - <https://ubuntu.com/security/CVE-2020-29661>

## Tooling

- **vmlinux-to-elf** 1.4.0 by **Marin Moulinier** — <https://github.com/marin-m/vmlinux-to-elf> — GPL-3.0-or-later. Used offline to recover an analyzable ELF and symbol addresses from the stock raw kernel image. The tool is not bundled or required at runtime; only the recovered stock symbol addresses are used in the exploit.
- **Android NDK / Clang/LLVM** (r30 toolchain) and Android Bionic headers/libraries were used to build and run the aarch64 binaries. Those components remain under their respective licenses; only the small compiled executables in `bin/` are included here.

## Original work

- GILLBREAK exploit design, implementation, runner, and whitepaper: **Kelly Elton**, 2026.

# GILLBREAK

## A temporary kernel root for the Pixel 2 (`walleye`) on Android 11

**Author:** Kelly Elton  
**Date:** December 2026  
**Target:** Google Pixel 2 (`walleye`), Android 11 final build  
**Build fingerprint:** `google/walleye/walleye:11/RP1A.201005.004.A1/6934943:user/release-keys`  
**Kernel:** `4.4.223-g52750b8f2138-ab6846512`  
**Component:** `TIOCSPGRP` process-group reference-count race (CVE-2020-29661), chained to a controlled `free_pid()` arbitrary write.

---

## 1. Abstract

GILLBREAK is an end-to-end exploit for the final stock Android 11 build on the Google Pixel 2 (`walleye`). It starts as an ordinary Android `shell` process, exploits a race in the tty `TIOCSPGRP` path to free a `struct pid` that is still referenced by an accepted AF_UNIX socket, and then carefully reuses that freed 128-byte slab slot.

The exploit turns the dangling pid into three primitives:

1. A reliable **heap oracle** through `SO_PEERCRED`, because the kernel interprets attacker-controlled `unix_address` bytes as a `struct pid`.
2. A **live-pid UAF**, by placing a newly created thread's `struct pid` in the freed slot, freeing it through the dangling socket reference, and reclaiming it with a blocked `sendmsg` control buffer.
3. A **controlled `free_pid()` write**, by exiting the thread while its pid pointer references a forged `level=1` pid object. `free_pid()` performs two `hlist_del_rcu()` writes: one zeroes `selinux_enforcing`, and one repairs the `capable` LSM hook list after removing `cap_capable`.

The result is temporary root: `setresuid(0,0,0)` succeeds, SELinux is permissive, and the capability hook list is coherent. The changes live only in kernel memory and disappear on reboot.

The exploit is intentionally narrow. It hardcodes stock symbol addresses for this exact kernel, relies on specific slab geometry and Pixel 2 per-task allocation behavior, and uses the world-writable tracefs interface on this build to recover the KASLR slide.

---

## 2. Target and threat model

GILLBREAK assumes:

- The device is a Pixel 2 (`walleye`) with 8 CPUs, `arm64-v8a`, final Android 11 build.
- The attacker can run code as Android's `shell` user (uid 2000) via USB debugging.
- SELinux is in the stock enforcing state on a clean boot.
- The device is not already modified in kernel memory; the exploit needs a clean boot for deterministic slab behavior.
- No bootloader unlock is required. The phone remains locked-verified-boot; the exploit only affects the running kernel.

It does **not** attempt to unlock the bootloader, disable verified boot, make root persist across reboot, or modify the boot/system partitions.

---

## 3. The vulnerability: CVE-2020-29661

Linux tty ioctls can change the foreground process group of a controlling terminal. `TIOCSPGRP` updates `tty->pgrp` to a process group whose `struct pid` is reference-counted with `get_pid()` / `put_pid()`.

The vulnerable code performs the old-pgrp reference drop without sufficient serialization. Two concurrent `TIOCSPGRP` calls can both observe the same previous foreground process group and both call `put_pid()` on it, producing an extra reference drop.

GILLBREAK arranges the victim's pid reference count to make that extra drop free a pid that is still in use:

1. A forked victim process `x` is placed in its own process group (`setpgid(0,0)`).
2. The parent connects a stream `AF_UNIX` socket from `x` to a listening socket and accepts it as `a`. The accepted socket stores `x`'s pid in `sk_peer_pid`, which holds one pid reference.
3. `TIOCSPGRP` on the controlling tty sets `tty->pgrp` to `x`'s process group, holding another reference.
4. The parent kills and reaps `x`. The task's own reference is gone, leaving exactly two references: the tty foreground group and the accepted socket's `sk_peer_pid`.
5. Two helper processes, pinned to separate CPUs and synchronized with shared memory, collide in `TIOCSPGRP`, targeting a different process group. Both drop the old `x` pgrp reference. The count goes `2 -> 1 -> 0` and `x`'s `struct pid` is freed while `a->sk_peer_pid` still points at the freed object.

After the race, `SO_PEERCRED` on `a` still asks the kernel to translate `sk_peer_pid` into a pid number. If the race worked and the object has not been reclaimed by something else, the dangling pointer is now a window into the slab allocator.

### 3.1 Why this is observable

`SO_PEERCRED` in `net/core/sock.c` calls `cred_to_ucred()`, which calls `pid_vnr(sk_peer_pid)`. In this kernel, `pid_vnr()` reads the current pid namespace and compares it against `pid->numbers[ilevel].ns`. If the namespace pointer does not match, it returns `0`.

That lets the exploit use `SO_PEERCRED` as a slab oracle without needing a separate leak:

- If a bound `unix_address` object reclaims the freed pid slot, the kernel interprets the socket name bytes as a `struct pid`.
- Setting the fake `numbers[0].ns` to the live `init_pid_ns` runtime address and `numbers[0].nr` to `MAGIC_NR` makes `SO_PEERCRED` return `MAGIC_NR`.
- Setting `ns` to zero makes it return `0`.

The listener's accepted socket thus remains a dangling reader of the target slot throughout phase 1.

---

## 4. KASLR slide recovery

The target kernel has KASLR enabled. On this build, tracefs is mounted and accessible to the `shell` user, and `trace_marker` is writable.

GILLBREAK:

1. Enables tracing and writes a unique marker to `/sys/kernel/tracing/trace_marker`.
2. Reads the raw per-CPU trace buffer (`trace_pipe_raw`).
3. Locates the `ftrace:print` entry containing the marker.
4. Extracts the raw instruction pointer of the event; on this kernel it falls inside `tracing_mark_write`.
5. Subtracts the stock static address of `tracing_mark_write` (`0xffffff8008167568`).
6. Aligns the result down to the 2 MiB kernel image alignment to obtain the KASLR slide.

The slide is written to `/data/local/tmp/gillbreak.slide` and reused for all static addresses in the exploit. This is a deterministic leak for this exact build; it is not a brute-force search.

---

## 5. Slab layout and the fake `struct pid`

On this kernel, the `pid` cache is merged into the 128-byte kmalloc cache (`:t-0000128`). The relevant stock layout of `struct pid` is:

| Offset | Field |
| --- | --- |
| `0x00` | `atomic_t count` |
| `0x04` | `unsigned int level` |
| `0x08` | `tasks[0]` (`PIDTYPE_PID`) |
| `0x10` | `tasks[1]` (`PIDTYPE_PGID`) |
| `0x18` | `tasks[2]` (`PIDTYPE_SID`) |
| `0x20` | `rcu_head rcu` |
| `0x30` | `numbers[0].nr` |
| `0x38` | `numbers[0].ns` |
| `0x40` | `numbers[0].pid_chain.next` |
| `0x48` | `numbers[0].pid_chain.pprev` |
| `0x50` | `numbers[1].nr` |
| `0x58` | `numbers[1].ns` |
| `0x60` | `numbers[1].pid_chain.next` |
| `0x68` | `numbers[1].pid_chain.pprev` |

An abstract AF_UNIX `bind()` allocates a `unix_address` object in the same 128-byte cache. The address name data begins at a small fixed offset in the object, so crafting the socket name lets the exploit control the pid fields that the kernel will read through the dangling `sk_peer_pid`.

### 5.1 Phase 1 — reclaim and custody

The exploit creates spare AF_UNIX sockets, races the tty, and then binds spare sockets with abstract names whose fake pid has `ns = 0`.

- If the race freed the victim's pid and a bind allocates the freed slot, `SO_PEERCRED` returns `0`.
- That socket becomes `owner`, and its `unix_address` lives in the target slot `S`.
- The exploit validates and maintains custody with `SO_PEERCRED` as it moves through subsequent phases.

No log output is emitted during this critical scan, because logging allocates kernel memory and would disturb the slab.

---

## 6. Phase 2 — placing a live pid in the slot

The exploit now wants a live, controllable `struct pid` at `S` so it can:

- read the fake pid back from user space, and
- later trigger the kernel's pid release path on command.

It creates a thread with `clone(CLONE_THREAD | CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_IO)`.

### 6.1 Absorbing allocations before `alloc_pid`

A naive `clone()` is not the only kmalloc-128 consumer. On this Pixel 2 kernel, `sched_fork()` calls `cpufreq_task_stats_alloc()`, which performs:

- one kmalloc-512 allocation for the per-task cpufreq state array, and
- two 64-byte `kzalloc()` allocations for per-task concurrent-time arrays.

With the 128-byte minimum kmalloc size on this arm64 configuration, those two 64-byte allocations are both in `kmalloc-128` and happen before `alloc_pid()`.

If the slot `S` is simply freed and `clone()` is called, the cpufreq kzallocs consume `S` before `alloc_pid()` can, and the thread's pid lands elsewhere.

To force `alloc_pid()` onto `S`, the exploit uses two decoy `unix_address` allocations:

1. Two carrier sockets, created earlier, are bound on the winning CPU while `S` is still owned by the first socket. Their `unix_address` objects consume two free objects on the current slab page.
2. The exploit closes `owner`, returning `S` to the same CPU's freelist.
3. It closes the two carrier sockets, placing exactly two decoy objects above `S` in the freelist.

The two cpufreq kzallocs consume the decoys. `alloc_pid()` then allocates `S` for the new thread.

The thread stack is pre-faulted before the race. An un-faulted stack would add page-fault allocations in the middle of the clone path and change the heap sequence.

### 6.2 Verifying the placement

After clone, the exploit checks `SO_PEERCRED(acc)`. Since `acc->sk_peer_pid` still points at `S`, and `S` is now the thread's `struct pid`, `SO_PEERCRED` must return the new thread's TID. That is a direct, positive confirmation that the live thread pid is at `S`.

If the check fails because the slab page geometry was unfavorable, the attempt is abandoned cleanly and the runner retries in a fresh exploit process after cleaning helper children.

---

## 7. Phase 3 — freeing the live pid and reclaiming it with controlled bytes

### 7.1 Freeing the live pid

The accepted socket `acc` still has `sk_peer_pid == S`. Closing `acc` drops that reference. The live thread has not exited, but its pid was allocated with `count = 1`; `put_pid()` sees the count and calls `kmem_cache_free()` on `S`.

The thread is now running with `task->pids[PIDTYPE_PID].pid == S`, where `S` is freed.

`close(acc)` also frees the socket's SELinux socket-security object and possibly its socket wait queue. Those extra kmalloc-128 frees can land above `S` on the current CPU freelist. To tolerate that, the exploit uses **six** blocked `sendmsg()` helpers rather than one.

### 7.2 The `sendmsg` control-buffer spray

Each helper is a separate process pinned to the same CPU as the freed slot. Each blocks in a `sendmsg()` on a loopback TCP socket whose send buffer has been filled to capacity.

Before the protocol blocks, `___sys_sendmsg()` allocates a 128-byte control buffer with `sock_kmalloc()` and copies a user-supplied `msg_control` buffer into it. In this configuration that buffer is a `kmalloc-128` object.

All six senders use the same fabricated 128-byte payload. They run after `close(acc)`. Whichever allocation lands on `S` (or on an extra free slot above `S`) writes the fake pid and remains blocked, keeping the object allocated. The other senders simply occupy other freed slots.

### 7.3 The forged pid

The payload sets:

- `count = 0x100` so the later RCU callback cannot release the buffer prematurely;
- `level = 1`;
- `tasks[0..2]` empty;
- `numbers[0].nr = 2`, `numbers[0].ns = runtime init_pid_ns`;
- `numbers[1].nr = 2`, `numbers[1].ns = runtime init_pid_ns`;
- `numbers[0].pid_chain = { next = 0, pprev = &selinux_enforcing }`;
- `numbers[1].pid_chain = { next = &selinux_hooks[8].list, pprev = &security_hook_heads.capable }`.

The `level = 1` is important because `task_active_pid_ns(current)` resolves the active namespace through the current task's own pid: `current->pids[PIDTYPE_PID].pid->numbers[level].ns`. With `level = 1`, it reads `numbers[1].ns`, so both `numbers[1].ns` and the level-1 chain must be coherent.

The child is woken and calls `gettid()`. With the fake pid in place, `sys_gettid()` follows `task_pid_vnr(current)` → `__task_pid_nr_ns()` → `pid_nr_ns()` and returns `numbers[0].nr = 2`. This proves that the live thread is now looking at the reclaimed fake object.

---

## 8. Phase 4 — turning exit into two writes

The parent signals the child to exit. The child is a non-leader thread in a live thread group, so its exit path sets `EXIT_DEAD` and calls `release_task()` from `exit_notify()`.

`release_task()` does the following relevant work:

1. `proc_flush_task()` walks `pid->level` levels of the pid and its tgid. Because the forged pid has `level = 1`, `numbers[0].ns` and `numbers[1].ns` both point to `init_pid_ns`; this is why the payload needs valid `numbers[1]`.
2. `__exit_signal()` calls `__unhash_process(tsk, group_dead=false)`, which calls `detach_pid(tsk, PIDTYPE_PID)`.
3. `detach_pid()` → `__change_pid()` removes the task's pid link with `hlist_del_rcu()`, sees all `tasks[]` empty, and calls `free_pid(pid)`.

`free_pid()` iterates `i = 0..pid->level` (0 and 1):

- `hlist_del_rcu(&upid->pid_chain)` performs the controlled write:
  - For `i = 0`, `pid_chain.next = 0`, `pid_chain.pprev = &selinux_enforcing`, so `*pprev = next` writes an 8-byte zero over `selinux_enforcing`.
  - For `i = 1`, `next = &selinux_hooks[8].list` and `pprev = &security_hook_heads.capable`. `*pprev = next` makes the head point to `selinux_capable`, and `next->pprev = pprev` repairs the list's back-pointer. `cap_capable` (the capability hook) is unlinked from the `capable` hook list.
- It decrements `init_pid_ns.nr_hashed` twice.
- `free_pidmap()` is called for both forged upids with `nr = 2`; this touches a valid pidmap page in `init_pid_ns`.
- `call_rcu(&pid->rcu, delayed_put_pid)` schedules the pid's RCU cleanup. Because `count` is `0x100`, `delayed_put_pid()` eventually decrements it to `0xff` and does not free the sender's control buffer.

### 8.1 Why the hook list remains coherent

On this kernel there are only two `capable` hooks: `cap_capable` (from the capability LSM) and `selinux_capable` (from SELinux). The write removes `cap_capable` and leaves the list as:

```
security_hook_heads.capable <-> selinux_hooks[8].list <-> head
```

`selinux_enforcing` is now zero also, so SELinux's `avc_denied()` returns success while auditing/updating the AVC. With `cap_capable` gone and SELinux permissive, `capable()` succeeds for ordinary capability checks.

The parent polls `/sys/fs/selinux/enforce` until it reads `0`, then calls `setresgid(0,0,0)` and `setresuid(0,0,0)`. The exploit logs `uid=0` and pauses, keeping the blocked senders and reclaimed object alive.

---

## 9. Why the exploit must stay parked

The forged object at `S` is held by one of the blocked senders. The child thread's task struct has already been detached from the pid, and `free_pid()` has queued its RCU callback. The process must not close the reclaimed control buffer or free `S` while the state is live:

- If the control buffer were freed, `S` could be reallocated and its forged fields overwritten while other paths still reference it.
- If the accepted socket were still around and reused after `S` held a `unix_address`, closing it would run `put_pid()` on non-pid bytes, which can panic because `level` would be an address length such as 88 and `numbers[88]` would be out of bounds.
- Killing the parked exploit group can therefore cause a reboot. The safe cleanup is a reboot, which clears all processes and restores the stock kernel.

The runner deliberately leaves the parked parent and blocked senders alone after success.

---

## 10. Reliability and failure modes

GILLBREAK is probabilistic in two places:

1. **The race.** Two synchronized `TIOCSPGRP` ioctls must overlap on the same tty pgrp. The exploit uses two helper processes pinned to different CPUs and a shared-memory barrier. It ignores rounds where the accepted socket's `SO_PEERCRED` still matches the reaped victim and starts fresh rounds. If a round misses, the runner kills that attempt's idle caller/helper children (leaving the parked parent untouched) and starts a new exploit process.
2. **Slab page placement.** After reclaiming `S`, the two decoy carrier allocations must land on `S`'s current CPU slab page. If the page had fewer than two free slots, the placement check fails (`TEST_FAIL`) and the runner retries.

Other important constraints:

- A clean boot is required. If `selinux_enforcing` is already 0 or old exploit processes exist, the runner refuses to run until reboot.
- The exploit must use the exact stock symbols and layout for this build; a different build requires re-extracting symbols and re-validating the allocation choreography.
- The exploit pins helper processes to specific CPUs. Background load can reduce race probability but does not change correctness.
- The KASLR leak requires the stock tracefs permissions. Locked-down or custom policies can change this.
- The exploit does not touch the bootloader; verified boot remains green and the device remains locked.

---

## 11. Hardcoded stock symbols

All addresses below are static addresses in the stock Pixel 2 kernel image and are adjusted by the leaked KASLR slide at runtime:

| Symbol | Static address |
| --- | --- |
| `tracing_mark_write` | `0xffffff8008167568` |
| `init_pid_ns` | `0xffffff800a0c00d8` |
| `selinux_enforcing` | `0xffffff800a46e548` |
| `security_hook_heads` | `0xffffff800a0efc00` |
| `security_hook_heads.capable` | `0xffffff800a0efc80` |
| `capability_hooks` | `0xffffff800a0ef9b8` |
| `selinux_hooks` | `0xffffff800a0f43c0` |
| `selinux_hooks[8].list` | `0xffffff800a0f44c0` |

The kernel and `System.map` of the matching factory image are the authoritative source for these values.

---

## 12. Mitigations and defenses

For defenders, the relevant lessons are straightforward:

- **Patch CVE-2020-29661** and keep the tty process-group update path serialized/refcount-safe.
- **Restrict tracefs access** for untrusted domains; a world-writable tracing interface can leak kernel addresses via raw ftrace events.
- **Keep SELinux enforcing** and avoid exposing weak LSM hook-list invariants; this exploit relies on the exact two-entry `capable` hook list and on `security_hook_heads` being writable `.data`.
- **Do not treat `struct pid` as attacker-controlled data**: a dangling pid pointer becomes a powerful type-confusion/read oracle through `SO_PEERCRED` and eventually a write through `free_pid()`.
- **Harden post-free pointer handling**: RCU, reference counting, and socket credential caching should not allow a released pid object to be reallocated while still referenced.
- **Detection opportunities** include unusual `TIOCSPGRP` bursts, abstract AF_UNIX binds with crafted 88-byte names, `SO_PEERCRED` calls on stale peers, long-lived blocked `sendmsg` processes with 128-byte control buffers, and `SELinux` enforce changing without a reboot.

---

## 13. Limitations and scope

- Exact Pixel 2 final stock build only. Not a generic Android or Linux root tool.
- Temporary root until reboot; no persistent root, no bootloader unlock, no custom OS.
- No arbitrary payload execution by itself; after root, `gillbreak_rootshell` provides a uid-0 command/root shell for the current boot.
- The exploit focuses on a single known build because reliability came from understanding its exact allocation and security-hook layout rather than building a generic exploit framework.
- This paper documents a proof of concept for authorized research on a device I own. Use it responsibly.

---

## 15. AI-assisted development retrospective

GILLBREAK was directed by Kelly Elton and carried out in collaboration with three concurrent AI-agent sessions running in OpenCode v2.5.1 (agent mode `build`, provider `nearai`, variant `high`), coordinated through Orca terminal panes and Orca orchestration mail. The work is a useful case study in how far agents can take a low-level security-research task—and where the time and money actually go.

### 15.1 Division of labor

| Role | Session | Model | What it contributed |
| --- | --- | --- | --- |
| Device/ADB and primary research | ADB phone pairing session | `deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated` | Established ADB control, device exploration, race-oracle development, socket custody work, and repeated on-device validation. |
| Independent analysis and review | Collaborate tab | `deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated` | Independent research, alternate race topology, endgame review, source/DWARF checks, and peer handoffs. |
| Integration and endgame | Phone jailbreak/root session | `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated` | Resolved the deterministic KASLR leak, calibrated the slab choreography, completed the root chain, extracted Authy data, and packaged GILLBREAK. |

All three sessions saw the same target requirements and communicated through artifacts and Orca mail rather than editing the same terminal.

### 15.2 Strategies that worked

- **Source of truth over memory.** Every kernel claim was checked against the exact 4.4.223 source tree, the matching stock Pixel 2 kernel image, and recovered symbols. The target-specific static addresses were extracted from the factory kernel with `vmlinux-to-elf`; a previously assumed local-build symbol base was off by `0x20000`, which explained an entire failed KASLR sweep.
- **Parallel research + adversarial review.** Multiple agents independently examined the race, refcount behavior, slab layout, and hook lists. Peer handoffs caught wrong assumptions (for example, the tty pid count path and the SLUB free-pointer consequences) before they became destructive experiments.
- **Use the kernel as an oracle.** Rather than guessing which heap slot the fake object landed in, `SO_PEERCRED` returned `0` versus `MAGIC_NR` depending on the forged pid namespace pointer. This turned an otherwise blind race into a testable state machine.
- **Stage gates before destructive writes.** The exploit validated each phase—race, reclaim, live-pid placement (`peer == tid`), `sendmsg` reclaim (`gettid == 2`), then controlled writes—before enabling the two `free_pid()` writes. Calibration programs measured how many decoy slots were needed for the `cpufreq` allocations and confirmed `close(acc)` extra frees were covered by six blocked senders.
- **Clean device state as a first-class requirement.** Failed runs park dangerous dangling pids. Reboots and clean-boot guards became part of the workflow; helper children of missed attempts were stopped while the parked parent was preserved; teardown rules were learned from actual panics and encoded in the runner.
- **Small, cheap experiments.** Short targeted probes answered allocator questions (thread stack prefaulting, carrier socket decoy placement, KASLR raw trace leak) much faster than reasoning about the whole exploit at once.
- **Handoffs and externalized memory.** Concise handoff messages, source snippets, logs, and test artifacts let agents recover from long sessions and concurrent device access.
- **Data minimization.** When extracting Authy data, agents copied and renamed paths without reading file contents into the model context. Only counts and byte sizes were inspected.
- **Productization at the end.** The last phase converted research artifacts into a guarded, reproducible CLI with readiness checks, explicit upgrade guidance, retry handling, an agent JSON/command interface, and documentation.

### 15.3 What was hard or inefficient

- **Long-lived sessions are expensive.** The two 1017 sessions and the 1214 session accumulated very large cached contexts and hundreds of tool steps. Cost was dominated by repeated prompt cache reads and long device loops, not by any single giant response.
- **Probabilistic hardware work is slow.** Race attempts, reboots, slot placement failures, and device load at one point required retrying a 2,500-round attempt and cleaning helper processes between tries.
- **Over-optimism after a primitive works.** A real reclaim and socket custody loop did not imply the endgame was automatically ready; allocation ordering in `sched_fork()`, thread-stack page faults, and `close(acc)` frees all had to be discovered empirically.
- **Communication latency and overlap.** Concurrent sessions occasionally duplicated exploration or waited on Orca mail. Clear ownership of the device and explicit no-touch handoffs were important.
- **Agent-visible data hygiene needs explicit rules.** A direct instruction was required to keep Authy secret material out of model context while still copying it to the host.

### 15.4 Measured time, tokens, and cost

Numbers below were read from the OpenCode session database at the end of the exploit and packaging work; the final documentation pass adds a small amount. Costs are OpenCode's model-pricing estimates, not an invoice. "Active" time is the sum of model generation and tool execution durations for each session; it is concurrent across agents, while the project calendar span is wall clock.

| Metric | Value |
| --- | ---: |
| Agent sessions | 3 |
| Models | DeepSeek V4.1 Flash 1017-abliterated (2 sessions), 1214-abliterated (1) |
| Project calendar span | 119.2 h (4 d 23 h 13 min) |
| Summed session wall spans | 152.7 h |
| Active agent time (model + tools) | ~37.9 h (22.6 h model + 15.3 h tools) |
| Assistant turns | 2,040 |
| User turns | 101 |
| Tool calls | 2,263 (`shell` 1,907, `edit` 159, `write` 119, `execute` 30, `websearch` 16, `read` 14, `question` 7, `webfetch` 6, `skill` 5) |
| Input tokens (uncached) | 17,562,003 |
| Output tokens | 788,399 |
| Reasoning tokens | 2,300,638 |
| Cache-read tokens | 865,538,304 |
| Cache-write tokens | 0 |
| Sum of all recorded token counters | 886,189,344 |
| Non-cache tokens (input + output + reasoning) | 20,651,040 |
| Recorded model cost | $14.17 |
| Cost split | 1017: $8.32 (58.7%); 1214: $5.85 (41.3%) |
| Cost per assistant turn | ~$0.0069 |
| Cost per tool call | ~$0.0063 |
| Effective cost per active agent-hour | ~$0.37 |

About **98.0% of prompt tokens were cache reads**, which is why the raw token counter is so much larger than the dollar cost. The 1017 model spent most of its budget on the long-lived device-research session; the 1214 session completed the endgame and repository work for about 41% of the total cost.

### 15.5 Takeaways for AI-assisted security research

1. **Pin the exact target first.** A fingerprint, kernel build, and authoritative symbol manifest prevent hours of work against the wrong layout.
2. **Give agents a fast, truthful oracle.** Stage-gated checks beat speculative reasoning; preserve the oracle in the runner.
3. **Use multiple agents for independent review, not just parallel typing.** The most valuable peer contributions were corrections to assumptions and handoffs of tested facts.
4. **Budget for device wall time, not just tokens.** Reboots, race retries, and device instability dominated elapsed time; the financial model cost was modest (~$14) for a multi-day exploit effort.
5. **Force periodic compression.** Keep a concise research log, symbol table, and current hypotheses; restart or hand off sessions when context grows large.
6. **Keep secrets out of context.** Copy and transfer sensitive data with shell commands and verify by metadata only.
7. **Human direction still matters.** Scope, safety boundaries, when to stop, persistence decisions, and final acceptance were set by the operator; the agents supplied research velocity, source-level rigor, and persistence across many failed attempts.

---

## 16. References

- Linux kernel tty ioctl path: `TIOCSPGRP` / `tty_jobctrl.c`, `tty_ioctl.c`.
- Linux kernel pid management: `kernel/pid.c` (`alloc_pid`, `free_pid`, `__change_pid`, `detach_pid`).
- Linux kernel pid namespace resolution: `__task_pid_nr_ns`, `pid_nr_ns`, `task_active_pid_ns`.
- Linux kernel credentials/peer pid: `net/core/sock.c` (`SO_PEERCRED`, `cred_to_ucred`).
- Linux kernel LSM hook infrastructure: `include/linux/lsm_hooks.h`, `security/security.c`, `security/commoncap.c`, `security/selinux/hooks.c`.
- Linux kernel AF_UNIX address allocation and `sendmsg` control buffers: `net/unix/af_unix.c`, `net/socket.c` (`___sys_sendmsg`, `sock_kmalloc`).
- CVE-2020-29661: Linux kernel tty `TIOCSPGRP` reference-count race, discovered by Jann Horn (Google Project Zero, December 2020); upstream fix commit `54ffccbf053b` (`tty: fix ->pgrp locking in tiocspgrp()`). References: <https://nvd.nist.gov/vuln/detail/CVE-2020-29661>, <https://ubuntu.com/security/CVE-2020-29661>.
- Google Pixel 2 (`walleye`) factory image, Android 11 final build `RP1A.201005.004.A1`: <https://developers.google.com/android/images#walleye>. Stock kernel image used for symbol recovery and validation; not redistributed in this repository.
- `vmlinux-to-elf` 1.4.0 by Marin Moulinier (GPL-3.0-or-later), <https://github.com/marin-m/vmlinux-to-elf>. Used offline to recover an analyzable ELF and symbols from the stock kernel; not bundled or required at runtime.
- Android NDK / Clang/LLVM (r30) and Android Bionic headers/libraries for building the aarch64 userspace binaries; subject to their respective licenses.

See [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md) for the full attribution list.

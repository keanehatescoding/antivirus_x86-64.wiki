# Kernel Module (`av/`)

The single, evolving kernel module. Milestones are marked with git tags, not parallel folders.

| File | Purpose |
|---|---|
| `main.c` | kprobe hooks (`execve`, `openat`, `unlink`, `unlinkat`, `rename`, `renameat`, `renameat2`), workqueue dispatch, multi-algorithm hashing, taint check |
| `sigtable.c/.h` | kernel hashtable signature store + `/proc` interface |
| `netlink_chan.c/.h` | Generic Netlink channel to `avd` — see [[Netlink Protocol]] |
| `netlink_proto.h` | protocol definitions shared with `userspace/avd` |
| `behavior.c/.h` | behavioral heuristics (v0.8.0) — see [[Behavioral Heuristics]] |

## Hooking model

kprobe hooks on the syscall entry points; the actual scan/decision work happens on a **workqueue**, not inline in the kprobe handler — kprobe context is atomic-ish and unsuitable for anything that can block (a netlink round-trip to `avd`, for instance). `av_work_fn` is the workqueue callback that owns the netlink wait and the kill decision. See [[Architecture]] for why this split exists at all.

## Signature store (`sigtable.c`)

An in-memory kernel hashtable exposed via `/proc/kernel_av_signatures` (managed through [[avctl CLI]]'s `add`/`del`/`list` commands). As of v0.2.0 the module auto-seeds the EICAR SHA-256 signature at load time. All `/proc`-backed state (signatures, trust list, protected paths, daemon policy) is **memory-only** and resets on `rmmod`/reload — see `avctl save`/`load` in [[avctl CLI]] for the persistence workaround.

## Structured logging

Every detection/clean/suppressed event is a single grep/awk-parseable `dmesg` line (`v1.0.0`):

```
event=detected action=kill type=signature path="..." reason="..." pid=N
event=clean type=daemon path="..." pid=N md5=... sha1=... sha256=...
event=suppressed action=none type=behavioral path="..." reason="..." pid=1
```

## Known, documented limitations

- **Kprobe symbol/argument layout is kernel-version-sensitive.** Targets the modern x86_64 layout (kernels 5.7+, `__x64_sys_execve`, arguments inside an inner `pt_regs`). See [[Architecture]] for the arm64 note.
- **A known TOCTOU gap in `handler_pre()`** around when the exec'd pathname is captured relative to the exec itself. Reproduced on every CI run via `tests/qemu-boot/cold_launcher.c` (see [[CI and Packaging]]); three fix directions were considered and rejected (deferring the copy to workqueue context, failing closed on `-EFAULT`, switching to an LSM hook) — see the full account in `handler_pre()`'s comment in `main.c`. Tracked as an accepted, documented limitation, not silently glossed over (see [[Security Policy]]).
- `openat` is the only open-family syscall hooked — `open()` (without `at`) and `creat()` are separate syscalls on some architectures/libc versions and could evade this specific hook. Modern glibc routes through `openat` internally on Linux, covering the common case, but a determined evasion attempt might not be caught this way.

## Persistence: `avctl save`/`avctl load`

`/proc/kernel_av_signatures`, `/proc/kernel_av_trusted`, and `/proc/kernel_av_protected` are in-memory kernel hashtables — everything in them vanishes on `rmmod`. `/proc/kernel_av_daemon_policy` isn't a hashtable but resets the same way (always comes back up as fail-open on load). `avctl save <file>` dumps all four into a single file as replayable write-commands; `avctl load <file>` replays them. `scripts/av-reload.sh` wraps save → rmmod+insmod → load into one command (aborts before `rmmod` if the save step fails, so a write error never silently drops state):

```bash
sudo scripts/av-reload.sh                        # uses /etc/kernel-av/state.txt
sudo scripts/av-reload.sh /path/to/other/state.txt
```

There is still no *automatic* persistence across a bare `rmmod`/crash outside this script — anything that touches the module directly without going through it still loses unsaved state.

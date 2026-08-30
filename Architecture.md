# Architecture

## What lives in the kernel vs. userspace

Most of the project's functionality is deliberately **not** kernel code. The kernel module's job is narrow: intercept execve/file events cheaply, do fast checks (hash lookup, simple counters), and enforce (kill/deny). Anything slow, complex, or dependent on large libraries — YARA matching, ELF parsing, entropy math, fuzzy hashing — belongs in a userspace daemon that the kernel module talks to (via `/proc` or Generic Netlink). This is the same reasoning behind the workqueue design in `av/main.c`: you don't want blocking, heavyweight, or crash-prone logic running in kernel context on every process launch.

```
┌─────────────────────────┐          ┌──────────────────────────┐
│   av.ko (kernel)         │  netlink │   avd (userspace, root)   │
│   - kprobe hooks          │◄────────►│   - YARA scoring           │
│     (execve/openat/...)   │          │   - fuzzy hash (ssdeep/    │
│   - sigtable (/proc)      │          │     TLSH)                  │
│   - behavior.c heuristics │          │   - quarantine              │
│   - workqueue → avd        │          │   - control socket ────────┼──► avctl / av-gui
└─────────────────────────┘          └──────────────────────────┘
```

## Scope note on quarantine

Only detections that go through `avd` (YARA, API heuristics, ELF analysis, entropy, fuzzy hash) get their file **quarantined** (moved + `chmod 0000`). Kernel-only detections (exact signature match, behavioral heuristics) only **kill the process** — doing file rename/unlink from kernel space needs `vfs_rename()`/`vfs_unlink()`, genuinely risky and version-fragile kernel API territory (the same category of problem the netlink `genl_family` layout caused elsewhere in this project — see [[Netlink Protocol]]). Userspace `rename()`/`chmod()` carries none of that risk, so quarantine lives in `avd` instead of `main.c`.

## Repo layout

```
.githooks/          pre-commit (lint), pre-push (full test suite, only if av/ or avctl changed)
scripts/             setup-hooks.sh, av-reload.sh (rmmod+insmod without losing kernel state)
docs/                netlink-protocol.md, avd-socket-protocol.md, evasion-findings.md
packaging/           avd.service, org.hyprav.avctl.policy, flatpak/, appimage/, icons/
av/                  the kernel module — see [[Kernel Module]]
rules/               YARA rule tiers — see [[Detection Rules]]
corpus/              fuzzy-hash corpora (ssdeep + TLSH) — see [[Detection Rules]]
userspace/avctl/     CLI — see [[avctl CLI]]
userspace/avd/       daemon — see [[avd Daemon]]
userspace/av-gui/    GTK4 GUI — see [[av gui]]
tests/               five automated scripts + evasion/ + qemu-boot/ — see [[Testing]]
```

## Fail-open vs. fail-closed

A security tool that fails open on a daemon timeout has a different threat model than one that blocks execution until it gets an answer. HyprAV defaults to **fail-open** (treat the file as clean, let exec proceed) so a crashed/restarting `avd` can't become a system-wide denial-of-service against every unsigned exec. An operator running a hardened deployment can flip this at runtime with `avctl policy set fail-closed`. Full details, including a real timing caveat around flipping this live, are in [[Netlink Protocol]].

## Kernel version / architecture support

The kprobe-based `av/` module hooks the syscall entry point by symbol name. On x86_64 kernels 5.7+, the actual syscall wrapper is `__x64_sys_execve`, and its argument layout differs from older kernels (arguments live inside an inner `struct pt_regs`, not directly in the outer one, due to the syscall wrapper macro). The code targets that modern x86_64 layout. On arm64 the symbol is `__arm64_sys_execve` instead — check with:

```bash
sudo cat /proc/kallsyms | grep sys_execve
```

and adjust `HOOKED_SYSCALL_NAME` in the source accordingly. **x86_64 is the only architecture actually built/tested** (see [[Security Policy]]).

### Pre-existing kernel taint

`av_init()` checks the kernel's taint state (`test_taint()`) before setting up anything else, and logs a loud `dmesg` line (`event=kernel_tainted`) if the kernel was already tainted before `av.ko` loaded. This does **not** refuse to load — same fail-open-style reasoning as the daemon policy default: a security module that won't even start on an imperfect system is worse than one that starts and says so visibly. The point is analyst visibility, not gatekeeping.

It deliberately does **not** flag `TAINT_OOT_MODULE` or `TAINT_UNSIGNED_MODULE` — `av.ko` itself is out-of-tree and unsigned in every documented workflow, so those two flags get set by this module's own load unconditionally; checking for them would make the warning fire 100% of the time and mean nothing. Every other selected taint flag (`DIE`, `WARN`, `BAD_PAGE`, `CRAP`, `FORCED_MODULE`, `FORCED_RMMOD`, `MACHINE_CHECK`, `CPU_OUT_OF_SPEC`, `OVERRIDDEN_ACPI_TABLE`, `SOFTLOCKUP`, `LIVEPATCH`, `AUX`, `PROPRIETARY_MODULE`, `USER`, `RANDSTRUCT`, `FIRMWARE_WORKAROUND`) is one this module's own load cannot cause by itself — seeing any of them means something else is responsible. This is a narrower, more mechanical decision than kernel-*variant* allowlisting (e.g. restricting to `linux-hardened`/`linux-cachyos`), which is a separate, bigger tradeoff not implemented here: `uname -r` string-matching is easy to spoof and doesn't verify build provenance.

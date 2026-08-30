# HyprAV — Kernel-Level Linux Antivirus

A Linux kernel-level antivirus built incrementally as a final-year project: starting from bare LKM basics, through kprobe-based syscall hooking, to signature-based detection, YARA/heuristic/entropy/fuzzy-hash scanning, and behavioral heuristics. `av/` is a single evolving kernel module — milestones are marked with git tags, not parallel folders.

**All development and testing happens inside a VM.** Kernel modules can and will crash your kernel while you learn — snapshot your VM before every test run.

```
snapshot the VM
insmod av.ko
test
dmesg | tail -50
rmmod av
# if it panics/hangs: restore snapshot, fix, repeat
```

## Components

| Component | What it is |
|---|---|
| [[Kernel Module]] (`av/`) | kprobe hooks (execve/openat/unlink/rename family), signature hashtable, behavioral heuristics, Generic Netlink channel to `avd` |
| [[avd Daemon]] (`userspace/avd/`) | root daemon: YARA scoring, fuzzy hashing (ssdeep + TLSH), quarantine, Unix control socket |
| [[avctl CLI]] (`userspace/avctl/`) | manages signatures/trust/protected-paths/policy, talks to `avd`'s control socket, `save`/`load` persistence |
| [[av gui]] (`userspace/av-gui/`) | GTK4/Python management console, polkit-gated writes via `avctl` |

## Start here

- [[Architecture]] — what lives in the kernel vs. userspace, and why
- [[Building and Running]] — prerequisites, building `av.ko`, installing `avd` persistently
- [[Detection Rules]] — the YARA rule tiers and fuzzy-hash corpora `avd` scans with
- [[Behavioral Heuristics]] — the v0.8.0 kernel-side behavioral engine and its real false-positive incidents
- [[Testing]] — the five automated test scripts plus manual walkthroughs for every detection layer
- [[Evasion Findings]] — adversarial testing results against the engine itself
- [[Netlink Protocol]] / [[avd Socket Protocol]] — the two IPC channels, wire formats, auth model
- [[CI and Packaging]] — the three CI tiers and distro packaging (deb/Arch/Fedora/Flatpak/AppImage)
- [[Security Policy]] — scope, already-accepted tradeoffs, how to report a vulnerability

## Quick build

```bash
cd av && make && sudo insmod av.ko && dmesg | tail -20
```

See [[Building and Running]] for the full daemon/CLI/GUI setup.

Full historical detail (every incremental testing walkthrough, verbatim) still lives in the repo's [README](https://github.com/keanehatescoding/antivirus/blob/master/README.md) — this wiki is the organized/navigable version of the same material.

# Security Policy

This is a kernel module (`av.ko`) paired with a root-privileged userspace daemon (`avd`), a polkit-gated CLI (`avctl`), and a GTK4 GUI (`av-gui`). Bugs here can mean kernel panics, privilege escalation, or a root daemon acting on the wrong file — **report privately rather than opening a public issue or PR.**

The authoritative, up-to-date copy of this policy is [`SECURITY.md`](https://github.com/keanehatescoding/antivirus/blob/master/SECURITY.md) in the repo root; this page mirrors it for wiki navigation.

## Supported versions

No tagged releases yet; development happens on a single branch. Only current `master` HEAD is supported. Include the commit SHA you tested against (`git rev-parse HEAD`) in any report.

## Scope

**In scope:** `av/` (kernel module), `userspace/avd/`, `userspace/avctl/` (+ its polkit policy), `userspace/av-gui/`, and DKMS packaging scripts under `debian/`/`packaging/` (they run as root).

**Out of scope:** bugs in YARA/libfuzzy/vendored TLSH themselves (report upstream, unless the issue is in how this project calls them); "you didn't catch my sample" (tracked in [[Evasion Findings]], not a security bug).

## What counts as a security issue

For a kernel-level tool the bar is wider than typical userspace software:

- Kernel panics, hangs, or memory corruption reachable from an unprivileged process
- Privilege escalation via the kernel module, `avd` running as root, or `avctl`/polkit
- Auth bypass on either IPC channel — see [[Netlink Protocol]] (`CAP_NET_ADMIN` + portid pinning) and [[avd Socket Protocol]] (`SO_PEERCRED`)
- Quarantine bugs — path traversal, symlink races, or anything that makes quarantine act on the wrong file (see [[avd Daemon]]'s TOCTOU section)
- Anything that leaves the system fail-open after `avctl policy set fail-closed` was explicitly set

`docs/netlink-protocol.md`'s "Known limitations" section ([[Netlink Protocol]]) and [[avd Daemon]]'s TOCTOU section are the closest thing this project has to a running threat-model doc — daemon impersonation, forged scan requests, and a module-unload use-after-free were all real findings there, already patched, not hypotheticals.

## Already-known, already-accepted tradeoffs

Please don't file a report for these — deliberate and documented. A *new* way to defeat one is still welcome:

- **Fail-open by default** — see [[Netlink Protocol]] / [[Architecture]].
- **A known TOCTOU gap in `handler_pre()`** (kernel side), reproduced on every CI run via `tests/qemu-boot/cold_launcher.c` — see [[Kernel Module]] and [[CI and Packaging]].
- **x86_64 only** — hooks `__x64_sys_execve` by symbol name, won't build or load on arm64.

## Reporting

Preferred: GitHub's private vulnerability reporting on this repo (Security tab → **Report a vulnerability**). If that isn't turned on, email **159132270+keanehatescoding@users.noreply.github.com**.

Include: commit SHA tested, kernel version and distro (`uname -r`) and whether installed via `insmod` directly or a DKMS package, repro steps or PoC (expected vs. actual), and whether this was in a VM or bare metal — this project is developed and tested exclusively in VMs, snapshotted before every run.

## What to expect

Solo, final-year-project maintainer, not a security team — no corporate SLA, no bug bounty. Aim to acknowledge within about a week and keep reporters posted. Requests reasonable time to land a fix before public disclosure — happy to agree a specific timeline once the report is understood.

## Good-faith testing

Test kernel-panic or privilege-escalation scenarios in a VM you control — the same way this project's own test suite does — not against a shared or production machine.

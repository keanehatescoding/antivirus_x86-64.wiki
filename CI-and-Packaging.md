# CI and Packaging

## CI — three tiers on every push

Tiers 1 and 2 both run across the same three kernel versions (currently 6.12.96 LTS, 6.18.21 LTS, 7.1.4 stable — bumped as kernel.org publishes new point releases).

### Tier 1 — `.github/workflows/build-matrix.yml`

Compile-tests `av/` against gcc and clang. Catches API breakage across kernel versions (e.g. the `proc_ops`/`file_operations` split, syscall wrapper argument layout changes) — the version-fragility risk called out in [[Kernel Module]] and [[Architecture]]. Compile-only, not runtime testing — GitHub-hosted runners can't boot a different host kernel, so this can't confirm the module actually *works* on each version, only that it builds. Also covers the GCC/Clang [[Building and Running|toolchain]] matrix (6 legs total).

### Tier 2 — `.github/workflows/qemu-boot-test.yml`

Actually boots each kernel version in QEMU and confirms real runtime detection — `insmod av.ko`, exec a clean file (must NOT be killed), exec an EICAR file (must be killed, with the structured `event=detected` line present in `dmesg`). No busybox, no shell: `tests/qemu-boot/init.c` is a small statically-linked C program that runs as PID 1, loads the module directly via `init_module(2)`, and drives both checks itself. Falls back to TCG (software emulation) when `/dev/kvm` isn't usable, since free-tier runners have inconsistent KVM access — both paths are exercised and confirmed to work identically.

`tests/qemu-boot/init.c` touches the pathname before exec'ing (common case, detection works as intended). `tests/qemu-boot/cold_launcher.c` is a separate, minimal binary kept deliberately untouched-on-exec, specifically to reproduce the `handler_pre()` TOCTOU gap (see [[Kernel Module]]) on every CI run instead of letting it go unverified. Its result doesn't gate the job's PASS/FAIL — either outcome is informative — but it's printed to the serial log every run.

### Tier 3 — `.github/workflows/build-packages.yml`

Actually builds the `.deb` (Debian), `.pkg.tar.zst` (Arch), and `.rpm` (Fedora) packages under `packaging/`, on `debian:trixie`, `archlinux:base-devel`, and `fedora:latest` containers — catches a packaging regression (missing build-dep, broken Makefile override, stale pinned source) the same way Tier 1 catches a kernel-compat regression. Doesn't touch `av.ko` itself either way: `hyprav-dkms` ships it as DKMS *source* in all three formats, compiled later on the end user's own machine, not at package-build time.

## Packaging

| Package | Contents | Format |
|---|---|---|
| `hyprav-dkms` | `av.ko` DKMS source + `postinst`/`prerm` hooks | `.deb` (debian/), `.pkg.tar.zst` (packaging/arch/), `.rpm` (packaging/fedora/) |
| `hyprav` | `avd`, `avctl`, `av-gui`, systemd unit, polkit policy | same three formats |
| Flatpak / AppImage | `av-gui` only, not `av.ko`/`avd` | `packaging/flatpak/`, `packaging/appimage/` |

DKMS `postinst`/`prerm` scripts run as **root** — a bad one is a real security finding, not just a build issue (see [[Security Policy]]).

Since `av.ko` compiles later on the end user's machine via DKMS, the debian package build needs the GTK4/GObject-introspection build-time dependencies (`python3-gi`, `gir1.2-gtk-4.0`) present on the builder for `av-gui`'s `install` target (its Makefile depends on a `checkdeps` step that imports `gi` and loads GTK4) — missing them fails the build before `av-gui` is even installed.

See [[Building and Running]] for install-path overrides (`PREFIX`/`SYSCONFDIR`/`UNITDIR`/`DESTDIR`) used by packaging scripts, and [[av gui]] for the Flatpak/AppImage sandboxing details.

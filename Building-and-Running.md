# Building and Running

## Prerequisites (inside the VM)

```bash
sudo apt update
sudo apt install build-essential linux-headers-$(uname -r) git
```

## Building the kernel module

```bash
cd av
make
sudo insmod av.ko
dmesg | tail -20
sudo rmmod av
```

### Toolchain support (GCC / Clang)

A kernel module generally must be built with the same compiler family as the target kernel — this matters when testing against a Clang-built kernel (e.g. CachyOS's `-clang` variant), especially under LTO/CFI configs. Rather than maintaining separate branches, the Makefiles take `CC`/`LLVM` overrides passed straight through to the kernel build system:

```bash
make                    # default: GCC
make CC=clang LLVM=1    # build against a Clang-built kernel
```

CI builds and tests both toolchains against all three kernel versions (6 matrix legs total) — see [[CI and Packaging]].

## Running `avd` persistently

Running `avd` by hand in a foreground terminal (see [[Testing]]) is right for development but doesn't survive a logout, crash, or reboot. `userspace/avd/Makefile` has an `install` target:

```bash
cd userspace/avd
make
sudo make install     # binary -> /usr/local/bin/avd
                       # unit   -> /usr/lib/systemd/system/avd.service
                       # rules/corpus -> /etc/hyprav/
sudo systemctl daemon-reload
sudo systemctl enable --now avd.service
sudo journalctl -u avd -f  # avd's stdout/stderr, same output as running it by hand
```

`install` does **not** enable or start the service itself — reviewing `packaging/avd.service` before enabling anything that scans and quarantines files with root privileges is worth the extra step. The unit runs `avd` as root with **no sandboxing** (`ProtectSystem=`, `DynamicUser=`, etc. would break it): `avd`'s whole job is reading arbitrary files anywhere on the system and moving malicious ones into quarantine, which is fundamentally privileged, system-wide work.

The `av` kernel module itself still has no systemd unit — `insmod` is a manual, documented step, so there's nothing to order `avd.service` against. `avd` fails fast with a clear error if the module isn't loaded yet (can't resolve the `av_genl` netlink family); the unit's `Restart=on-failure` with no burst limit means systemd just keeps retrying on a fixed backoff until the module shows up.

### Install path overrides

```bash
sudo make install PREFIX=/usr DESTDIR=/tmp/pkgroot
```

| Variable | Default | Meaning |
|---|---|---|
| `PREFIX` | `/usr/local` | Where files actually end up at runtime |
| `SYSCONFDIR` | `/etc/hyprav` | Where rules/corpus files live |
| `UNITDIR` | `/usr/lib/systemd/system` | Where the *rendered* `avd.service` gets installed (some distros expect `/lib/systemd/system`) |
| `DESTDIR` | (unset) | A staging root prepended to every installed path for **this one** `make install` invocation — for packaging scripts assembling a tree before archiving. Not part of where `avd` actually runs. |

`avd.service` is a template (`@BINDIR@`/`@SYSCONFDIR@` placeholders in `packaging/avd.service`) rendered against `PREFIX`/`SYSCONFDIR` at install time, so `ExecStart` always matches wherever `avd` was actually installed:

```
ExecStart=<PREFIX>/bin/avd <SYSCONFDIR>/rules <SYSCONFDIR>/fuzzy_hashes.txt /var/lib/av-quarantine <SYSCONFDIR>/tlsh_hashes.txt
```

`DESTDIR` is deliberately **not** substituted into `ExecStart`: an `avd.service` built with `DESTDIR=/tmp/pkgroot` still points at `<PREFIX>/bin/avd`, the real path once the staged tree is deployed to `/`, not `/tmp/pkgroot/<PREFIX>/bin/avd`.

```bash
sudo make install PREFIX=/usr UNITDIR=/lib/systemd/system DESTDIR=/tmp/pkgroot
```

## Installing av-gui

```bash
# avd itself must already be running — av-gui only talks to it and to avctl,
# it never touches the kernel module directly.
cd userspace/avd && make && sudo make install && sudo systemctl enable --now avd.service
cd ../avctl && make && sudo make install   # installs avctl AND its polkit policy —
                                            # privileged buttons in the GUI need both
cd ../av-gui && make && sudo make install
av-gui   # or find "HyprAV" in your application launcher
```

See [[av gui]] for the read/write architecture and Flatpak/AppImage notes.

## Environment overrides

- `AVD_SOCK_PATH` — read by both `avd` and `avctl`/the GUI; points at a non-default control-socket path (also used by `tests/test_avd_socket.sh` for a throwaway instance).
- `AVCTL_PATH` — read by the GUI only, to find the `avctl` binary.

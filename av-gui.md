# av-gui (`userspace/av-gui/`)

A GTK4/Python management console sitting on top of everything else — dashboard (`avd` status + counts), detections (recent verdict history), quarantine (list/restore/delete), an on-demand scan page, and signatures/trust-list/protected-paths/policy management. It's a normal desktop app, not a daemon — nothing to enable or start, just launch it.

| File | Purpose |
|---|---|
| `av_gui/app.py` | `Gtk.Application`, sidebar navigation |
| `av_gui/avd_client.py` | unprivileged control-socket client (`STATUS`/`VERDICTS`/`QUARANTINE LIST`) |
| `av_gui/procfs_client.py` | reads state via `avctl save -`, reusing `avctl`'s existing line format instead of a second parser |
| `av_gui/pkexec_helper.py` | runs privileged `avctl` commands via `pkexec`, async |
| `av_gui/pages/` | one module per page |

## Reads vs. writes

**Reads** go through two unprivileged paths, neither needing root:
- `avd`'s control socket directly for status/detections/quarantine (`avd_client.py` — see [[avd Socket Protocol]])
- `avctl save -` for signatures/trust/protected/policy (`procfs_client.py`)

**Writes** (every add/remove/restore/delete/scan button) run `pkexec avctl ...` (`pkexec_helper.py`), gated by the `org.hyprav.avctl.policy` polkit action — one authentication prompt per action, not a GUI that runs as root for its whole lifetime. `avd` independently re-checks the caller's uid via `SO_PEERCRED` on its own three privileged verbs regardless of how the request got there — this isn't the only gate.

## Installing

```bash
cd userspace/avd && make && sudo make install && sudo systemctl enable --now avd.service
cd ../avctl && make && sudo make install   # installs avctl AND its polkit policy —
                                            # privileged buttons need both
cd ../av-gui && make && sudo make install
av-gui
```

**`pkexec` only authorizes against `avctl`'s *installed* path.** polkit action files reference one fixed executable path (`org.freedesktop.policykit.exec.path` in `packaging/org.hyprav.avctl.policy`) — they can't match an arbitrary build-directory location the way the rest of this project's run-it-in-place workflow usually allows. Read-only pages work fine against a plain `./avctl` that's built but not installed; every privileged button needs the real `sudo make install` step in `userspace/avctl/` first.

Override `AVD_SOCK_PATH` and `AVCTL_PATH` for a non-default install or testing against a throwaway instance — see [[Building and Running]].

## Flatpak / AppImage builds

`packaging/flatpak/` and `packaging/appimage/` package **av-gui only** — not `av.ko` or `avd`. Neither a Flatpak sandbox nor an AppImage can contain a DKMS kernel module or a root systemd daemon talking to it over netlink, so `hyprav` + `hyprav-dkms` still need a native install (Arch/Debian/Fedora — see [[CI and Packaging]]) regardless; both are thin GUI clients on top of that installation, not an alternative to it.

The Flatpak build is sandboxed, so it can't reach `/run/avd/control.sock` or exec `avctl`/`pkexec` directly — `av_gui/host_exec.py` routes both through `flatpak-spawn --host` when it detects it's running inside one (`/.flatpak-info` present), a no-op everywhere else. See `packaging/flatpak/README.md` and `packaging/appimage/README.md` for build instructions and the full reasoning, including why the AppImage deliberately doesn't bundle GTK4/PyGObject itself.

**Neither packaging format has been build-tested** in an environment with `flatpak-builder`/`appimagetool` available — review the manifests before relying on them.

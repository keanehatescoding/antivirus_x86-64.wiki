# avctl CLI (`userspace/avctl/`)

CLI for managing kernel-side state and talking to `avd`'s control socket. Root-only for every write command and for `scan`/`quarantine restore`/`quarantine delete`; read-only commands don't require root.

## Signature DB (`/proc/kernel_av_signatures`)

```bash
./avctl add sha256 <hex> "some-name"
./avctl del sha256 <hex>
./avctl list
```

## Trust list (`/proc/kernel_av_trusted`)

A runtime-managed, **SHA-256-keyed** trusted-binary list that exempts the behavioral rapid-write counter specifically for vouched-for binaries. Keyed by hash, not path — a path-based allowlist is trivially spoofable by naming malware after a trusted binary and dropping it in the expected directory; a hash isn't. Everything else (signature matching, YARA/heuristics, entropy, fuzzy hashing, sensitive-path check, self-delete detection) still fully applies to a trusted binary. See [[Behavioral Heuristics]] for the incident that motivated this.

```bash
./avctl trust add <hash> "Zen Browser"
./avctl trust list
./avctl trust del <hash>
```

## Protected paths (`/proc/kernel_av_protected`)

```bash
./avctl protect add <path>
./avctl protect list
./avctl protect del <path>
```

## Daemon-unavailable policy (`/proc/kernel_av_daemon_policy`)

```bash
avctl policy get                    # fail-open | fail-closed
avctl policy set fail-closed        # requires root
avctl policy set fail-open          # back to the default
```

See [[Netlink Protocol]] for the fail-open/fail-closed design discussion, including a real timing caveat worth reading before flipping this on a live system.

## Persistence: `save` / `load`

All of the above are in-memory kernel state with no persistence of their own.

```bash
./avctl save /etc/kernel-av/state.txt
sudo rmmod av && sudo insmod av/av.ko
./avctl load /etc/kernel-av/state.txt
```

An entry that already exists on load (e.g. the auto-seeded EICAR signature on a fresh module load) is reported as skipped rather than an error. `scripts/av-reload.sh` wraps save → reload → replay into one command — see [[Kernel Module]].

**Known limitation**: a field value containing a literal tab or newline (a path or rule name could, in principle, on Linux) will misparse in the save-file's line format. Narrow, real-world-rare, not addressed — same class of limitation as `avd`'s control-socket row format (see [[avd Socket Protocol]]).

## Talking to `avd`'s control socket

`avctl` also talks to `avd`'s Unix control socket (see [[avd Socket Protocol]]) for on-demand scanning and quarantine management:

```bash
avctl scan <path>                       # root-only
avctl quarantine list
avctl quarantine restore <id>           # root-only
avctl quarantine delete <id>            # root-only
```

## GUI integration

`avctl` is also the privileged execution surface [[av gui]] uses via `pkexec`, gated by `packaging/org.hyprav.avctl.policy` — see that page for the full read/write split and why `pkexec` only authorizes against `avctl`'s *installed* path.

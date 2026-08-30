# Kernel ↔ Daemon Protocol (Generic Netlink)

`av/netlink_chan.{c,h}` + `userspace/avd/` establish the request/response channel between the kernel module and `avd`.

## Why Generic Netlink

Plain `/proc` works for occasional writes (adding signatures — see [[Kernel Module]]'s `sigtable.c`) but has no natural way for the **kernel to initiate** a message and get a **correlated reply** back per-event. Generic Netlink (genl) is the standard Linux mechanism for this (systemd, udev, `nl80211` all use it) and doesn't require reserving a new protocol number the way a raw `NETLINK_*` family would.

## Message flow

```
 kernel module                          avd (userspace daemon)
 --------------                          ----------------------
 module load
   |
   |<--------- AV_C_REGISTER ------------|   daemon starts, registers
   |           (captures daemon's                its netlink port ID
   |            portid for unicast)
   |
 [execve on an unknown file - no
  signature match in sigtable]
   |
   |---------- AV_C_SCAN_REQUEST ------->|   unicast to daemon's portid
   |           REQID, PID, PATH,             (kernel generates a unique
   |           SHA256                        REQID per request)
   |
   |                                     [ daemon opens the file, runs
   |                                       YARA / heuristics / fuzzy hash ]
   |
   |<--------- AV_C_VERDICT -------------|   REQID (echoed back),
   |           VERDICT (0=clean/                VERDICT, RULE_NAME
   |           1=malicious), RULE_NAME
   |
 [workqueue thread was blocked in
  av_netlink_scan_request(), wakes
  up via completion, matched by
  REQID; kills the process if
  VERDICT=malicious]
```

The workqueue thread (`av_work_fn` in `main.c`) blocks waiting for the verdict with a timeout (`DAEMON_TIMEOUT_MS`, default 12000ms — raised from an earlier 2000ms that was shorter than `avd`'s own 10s `SCAN_TIMEOUT_SECS`, dropping any verdict for a scan taking longer than 2s). This is safe because it's process context, not the atomic kprobe path.

## Fail-open vs. fail-closed

If the daemon isn't running, isn't registered, or takes too long, what happens next is an **operator-configurable policy**: fail-open (default — treat the file as clean, let exec proceed) or fail-closed (kill it, same as a confirmed malicious verdict). Fail-open remains the default to avoid a crashing/restarting daemon becoming a denial-of-service against every unsigned exec; a hardened/high-assurance deployment can flip it at runtime:

```bash
avctl policy get                    # fail-open | fail-closed
avctl policy set fail-closed        # requires root
avctl policy set fail-open          # back to the default
```

Backed by `/proc/kernel_av_daemon_policy` (0644, single `atomic_t`). Resets to fail-open on every module load/unload; `avctl save`/`load` round-trips it alongside signatures/trust/protected-paths (see [[Kernel Module]]).

**Timing caveat**: the policy is read inside `av_work_fn()` — at *verdict* time, asynchronously — not captured back at the kprobe/exec moment. A process that started (and was allowed past the kprobe) while still fail-open can still get killed if an operator flips to fail-closed before that exec's work item is processed, since the check reads the *current* value, not the value at launch time. With no daemon connected the scan fails fast rather than waiting the full timeout, so this window is normally small but not zero — and isn't scoped to some other process: flipping this from an interactive shell with no daemon running can catch that shell's own recent exec. Arguably defensible (fail-closed's whole point is not trusting anything in-flight without a verdict), but worth knowing before flipping it live.

## Commands

| Command | Direction | Purpose |
|---|---|---|
| `AV_C_REGISTER` | daemon → kernel | Daemon announces itself; kernel stores its netlink port ID for future unicasts. **Only one daemon connection supported** — a second `REGISTER` overwrites the stored portid. |
| `AV_C_SCAN_REQUEST` | kernel → daemon | Kernel asks the daemon to analyze a file. |
| `AV_C_VERDICT` | daemon → kernel | Daemon's answer, correlated by `REQID`. |

## Attributes

| Attribute | Type | Used in | Notes |
|---|---|---|---|
| `AV_A_REQID` | u64 | SCAN_REQUEST, VERDICT | Kernel-generated, monotonically increasing — matches concurrent requests to the right waiter. |
| `AV_A_PID` | u32 | SCAN_REQUEST | PID of the executing process (informational; kernel does its own `pid_task()` lookup for the kill). |
| `AV_A_PATH` | nul-string | SCAN_REQUEST | Absolute path to the file. |
| `AV_A_SHA256` | nul-string | SCAN_REQUEST | Precomputed SHA-256 (kernel already computed it for the signature check). |
| `AV_A_VERDICT` | u8 | VERDICT | `0` = clean, `1` = malicious. |
| `AV_A_RULE_NAME` | nul-string | VERDICT | Which rule/heuristic matched, for logging. |

## Known limitations and fixes

- **Single daemon only.** No multi-client support — a second `REGISTER` silently replaces the first. **Fixed**: `REGISTER` and `VERDICT` now require `GENL_ADMIN_PERM` (`CAP_NET_ADMIN`), and `VERDICT` is additionally checked against the currently-registered daemon's portid, closing a gap where any unprivileged local process could previously have disabled detection by registering first.
- **`avd` did not authenticate the sender of `AV_C_SCAN_REQUEST`.** `avd` never registers its own `genl_family` — it's a plain client socket — so `GENL_ADMIN_PERM` never applied to messages arriving at it. Any local process that knew `avd`'s portid (defaults to its pid via netlink autobind, so as discoverable as `pgrep avd`) could unicast a forged `SCAN_REQUEST` directly, bypassing the kernel and `CAP_NET_ADMIN` entirely. **Fixed**: `msg_handler()` in `avd.c` now rejects any `AV_C_SCAN_REQUEST` whose `nlmsg_pid` isn't `0` (kernel-origin).
- **Module could be unloaded while a callback was still running.** `genl_family` was missing `.module = THIS_MODULE`, so an `rmmod` racing an in-flight callback from `avd` was a genuine use-after-free of module `.text`. **Fixed** by adding `.module = THIS_MODULE`.
- **Fail-open on timeout/no-daemon**, as above. **Addressed**: no longer a fixed choice — runtime-configurable via `avctl policy set`. Not called "fixed" outright since it's a genuine tradeoff, not a bug.
- **Kernel netlink API surface is version-sensitive** — `genl_family` struct layout has changed across kernel versions (notably where `.policy` lives). This code targets the layout used in kernels 5.10+, covering all three CI targets (6.12/6.18/7.1.4).
- `avd` now runs real detection logic (weighted YARA scoring with override tier, fuzzy hashing, quarantine) — see [[avd Daemon]] and [[Detection Rules]].

## Automated coverage

`tests/test_netlink.sh` (see [[Testing]]) exercises this channel directly: `GENL_ADMIN_PERM` enforcement, malformed/oversized-attribute `AV_C_VERDICT` rejection, portid pinning, daemon re-registration, and a real end-to-end scan/verdict round trip through the actual `avd` binary — the fixes above are no longer just documented, they're regression-tested on every pre-push run.

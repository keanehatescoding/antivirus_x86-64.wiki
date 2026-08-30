# avd Control Socket Protocol (Unix Domain Socket)

Management channel between `avd` and its clients (`avctl`, [[av gui]]) — status, recent verdict history, quarantine list/restore/delete, and on-demand scanning. Separate from the kernel↔daemon Generic Netlink channel described in [[Netlink Protocol]]: that channel is kernel-initiated only, requires `CAP_NET_ADMIN`, and supports exactly one registered daemon — none of which fits an interactive management client.

## Why a second channel instead of extending netlink

Netlink's `AV_C_*` commands let the *kernel* ask *avd* to analyze a file it just intercepted, correlated by a kernel-generated `REQID` — fundamentally kernel-initiated. A management client asking "what got quarantined recently?" or "scan this file now" is the opposite direction with no kernel involvement; forcing it through the netlink family would mean either a second daemon "registering" (the kernel only tracks one `daemon_portid`) or loosening `GENL_ADMIN_PERM` — both worse than a purpose-built socket.

## Transport

- `AF_UNIX`, `SOCK_STREAM`, path `/run/avd/control.sock` by default (systemd's `RuntimeDirectory=avd` in `packaging/avd.service` owns `/run/avd`'s lifecycle; `avd` also creates the directory itself as a fallback for manual/test runs). Override with the `AVD_SOCK_PATH` environment variable, or `avd`'s 5th positional argument.
- `avd` `chmod`s the socket `0666` after `bind()` — every client can connect. What a connection is allowed to *do* is gated per command (see Authorization below).
- **One command per connection.** Connect, send one request line, read the response until the server closes the connection (EOF — no length prefix), disconnect. No session/keepalive.
- At most `AVD_CONTROL_MAX_CONNS` (32) connections open at once — beyond that gets `ERR too many concurrent control connections - try again shortly` and is closed immediately. Each connection has an `AVD_CONTROL_RECV_TIMEOUT_SECS` (5s) idle timeout on receiving its request line.

## Wire format

Request, one line, `\n`-terminated: `VERB [ARG ...]\n`, bounded by `AVD_SOCK_LINE_MAX` (`PATH_MAX + 256`) — a request that doesn't fit, or never sends a newline, is rejected as malformed rather than silently truncated.

Response, always starting with `OK\n` or `ERR <message>\n`. `OK` responses carrying data continue with a row count and the rows, terminated by `END` (deliberately explicit on both ends, so a client that mis-parses one row can still resynchronize by scanning for `END`):

```
OK
COUNT <n>
<row 1>
...
<row n>
END
```

Row fields are **tab-separated**. Known limitation, same class as `avctl save`/`load`'s: a field value containing a literal tab or newline (a path or rule name could, in principle, on Linux) will misparse. Not addressed — narrow, real-world-rare, would need a heavier framing format to fully close.

## Commands

| Command | Auth | Response |
|---|---|---|
| `STATUS` | any | 1 row: `uptime_secs\trules_loaded(0/1)\tfuzzy_corpus_count\ttlsh_corpus_count\tscan_queue_len\tscan_threads` |
| `VERDICTS RECENT <n>` | any, filtered | up to `n` most-recent rows *the caller owns* (newest first): `id\ttimestamp\tpid\tpath\tsha256\tverdict(CLEAN/MALICIOUS)\trule_name\tscore\ton_demand(0/1)` |
| `QUARANTINE LIST` | any, filtered | one row per quarantined file *the caller owns*: `id\toriginal_path\ttimestamp\trule_name\tsha256` |
| `SCAN <absolute-path>` | **root** | 1 row: `verdict(CLEAN/MALICIOUS)\trule_name\tscore\tsha256` |
| `QUARANTINE RESTORE <id>` | **root** | `OK` only, no rows |
| `QUARANTINE DELETE <id>` | **root** | `OK` only, no rows |

`<id>` is a quarantined file's basename with the `.quarantined` suffix stripped (exactly what `QUARANTINE LIST` returns in its first field) — not a path, must not contain `/`.

## Authorization

Gated **per command, not per connection** — matches this codebase's existing precedent of world-readable `/proc` state with writes checked separately. Right after `accept()`, `avd` reads the connecting process's credentials via `SO_PEERCRED` (kernel-populated at `connect()` time from the actual peer process — not attacker-writable, same trust boundary as `nlmsg_get_src()` on the netlink side). `SCAN`, `QUARANTINE RESTORE`, and `QUARANTINE DELETE` require `uid == 0`, returning `ERR permission denied ...` otherwise.

`STATUS` answers any peer with aggregate counts only. `VERDICTS RECENT` and `QUARANTINE LIST` also answer any peer, but each row is a specific file's path and SHA-256 — worth protecting like file contents themselves. Both filter rows to ones the connecting peer's uid owns (the scanned/quarantined file's original owner, not the triggering process's pid) before sending `COUNT`; `uid == 0` sees every row unfiltered. A row whose owner can't be determined is treated as root-only rather than shown to everyone.

Callers needing a privileged verb use `pkexec avctl scan|quarantine restore|quarantine delete ...` (see `packaging/org.hyprav.avctl.policy`) rather than talking to the socket as root directly — two independent checks in practice: polkit's prompt gates whether `pkexec` runs `avctl` as root at all, and `avd`'s own `SO_PEERCRED` check independently verifies the connecting process actually is root once it gets there.

## Known limitations

- **Verdict history is in-memory only**, a bounded ring buffer (`AVD_VERDICT_HISTORY_MAX`, 500 entries) — lost on every `avd` restart. Deliberate, matching this codebase's existing convention that runtime state is memory-only unless a save/load mechanism was explicitly added (see [[avctl CLI]]'s `save`/`load` for the kernel-state equivalent).
- **Tab/newline in a field value misparses** — see Wire format above.
- **No path-traversal protection needed on `SCAN`'s argument** beyond requiring it to be absolute — an arbitrary absolute path is exactly what `SCAN` is *for*.
- **`SCAN` is not rate-limited and does not share the kernel-triggered scan queue.** Unlike `AV_C_SCAN_REQUEST` (bounded worker pool, size/depth tunable via `AVD_SCAN_THREADS`/`AVD_SCAN_QUEUE_MAX`), a control-socket `SCAN` calls `perform_scan()` directly on that connection's own thread — bounded only by `AVD_CONTROL_MAX_CONNS` and the idle timeout, not by anything scan-specific. A root-authenticated client issuing many `SCAN` requests can run that many scans concurrently, uncoordinated with kernel-triggered scans.
- **`avd` must already be registered with the kernel module for the control socket to exist at all** — `main()` exits before starting the control socket if `genl_connect()`/`genl_ctrl_resolve()` fail. This means `av.ko` must be `insmod`'d before `avd` (and therefore before `avctl scan`/`quarantine`/any GUI use) will work, even though this protocol itself doesn't touch netlink.

# Behavioral Heuristics (v0.8.0)

`behavior.c`/`behavior.h` implement kernel-side behavioral detection, entirely in `av/` — no `avd` involvement, so these detections only **kill the process** (no quarantine; see [[Architecture]]'s quarantine scope note). Per-PID state, mutex-protected, reclaimed by a periodic GC sweep (`behavior_gc_fn`, every `GC_INTERVAL_MS` = 30s) via `find_vpid()` + `pid_task(..., PIDTYPE_TGID)` liveness checks rather than hooking process exit directly (avoids the same class of thread-group-teardown-timing kernel API fragility that bit the netlink `genl_family` design — see [[Netlink Protocol]]).

## Three signals

1. **Self-delete detection** — a process that deletes its own executable while running.
2. **Sensitive-path writes/deletes** — write-intent opens to paths containing `.ssh` etc.
3. **Rapid file modification** ("possible ransomware pattern") — more than `WRITE_OPEN_THRESHOLD` (50) **distinct** files touched within a sliding `WRITE_OPEN_WINDOW_MS` (2s) window.

Excludes `/sys`, `/proc`, `/dev`, `.cache` directories, and SQLite `-journal`/`-wal`/`-shm` files from counting, and exempts a runtime-managed trusted-binary-hash list (`avctl trust`) from the rapid-write counter specifically — every exclusion below was added after a real false-positive kill.

## Incident 1: tried to kill PID 1 on first real-VM test

```
kernel-av: DETECTED behavioral: rapid file modification (possible ransomware pattern)
"/sys/fs/cgroup/system.slice/systemd-logind.service/pids.max" (pid 1) - killing
```

**Root cause**: `systemd` (PID 1) routinely writes to many cgroup control files as normal service management. The original counter had no concept of "this is a kernel control-plane path, not user data." A separate false positive fired on `/dev/tty1`/`/dev/tty2` for the same underlying reason.

**Two fixes, both necessary:**
1. **Root cause fix**: paths under `/sys/`, `/proc/`, and `/dev/` are excluded entirely from both the rapid-write counter and the sensitive-path check.
2. **Hard safety net, independent of #1**: PID 1 can never be killed by this module, under any circumstance — defense in depth, not a substitute for the root-cause fix.

## Incident 2: browser storage engine killed as "rapid file modification"

```
kernel-av: DETECTED behavioral: rapid file modification (possible ransomware pattern)
"/home/.../.zen/.../storage/default/moz-extension+++<uuid>/.metadata-v2" (pid 87527) - killing
```

**Root cause**: a Firefox fork's storage engine rewrites a handful of its own small IndexedDB/metadata files repeatedly as normal browsing activity, easily exceeding 50 write opens in 2s. Unlike the PID 1 case, this isn't a path that should be excluded wholesale — a heuristic that special-cased every browser's profile directory would be pure whack-a-mole.

**Fix**: the counter now tracks **distinct paths** written in the window, not raw `openat()` call count. A dedup ring buffer (sized to `WRITE_OPEN_THRESHOLD`, so it can never overflow before the threshold itself fires) tracks path hashes seen so far in the current window; repeat opens of an already-seen path no longer increment the counter. A process rewriting the same few files hundreds of times a second no longer trips this heuristic, while a process touching 50+ *distinct* files in the same window — the actual ransomware pattern — still does.

## Incident 3: cache directories and SQLite journal files

```
kernel-av: event=detected action=kill type=behavioral path=".../cache2/entries/8A56..." reason="rapid file modification..." pid=1921
kernel-av: event=detected action=kill type=behavioral path=".../permissions.sqlite-journal" reason="rapid file modification..." pid=120852
```

**Root cause**: unlike incident 2 (a handful of files rewritten *repeatedly*), this is genuinely many *distinct* files — exactly the case the distinct-path dedup fix doesn't help with. A browser keeps many independent SQLite databases, and every transaction commit creates and deletes a `-journal`/`-wal` file as normal SQLite behavior; combined with cache2 entries, legitimate browsing comfortably clears 50 distinct paths in 2 seconds.

**Fix**: two new, narrow exclusions — not because these are kernel control-plane interfaces (like `/sys`/`/proc`/`/dev`), but because their entire purpose is disposable/regenerable data:
- **`/.cache/` substring match** (matches `/home/<user>/.cache/...` for any user).
- **`-journal`/`-wal`/`-shm` suffix match** — SQLite's transient transaction files.

Verified against the exact incident paths (all excluded) and against normal target paths like `~/Documents/report.docx`, `~/Downloads/file.exe`, `/etc/passwd` (all still correctly counted/flagged) — doesn't quietly widen into "ignore anything under the home directory."

**Known gap**: other apps' cache-like directories that don't use the `.cache` name (e.g. some Chromium apps use `~/.config/<app>/Cache`) aren't covered yet — the same substring-match pattern extends cleanly if needed.

## Incident 4: per-origin storage metadata — stepping back from whack-a-mole

```
kernel-av: event=detected action=kill type=behavioral
path=".../storage/default/https+++accounts.youtube.com^userContextId=6/.metadata-v2" (pid 188612)
```

Structurally different from all three fixes above: neither a repeated file, nor under `.cache`, nor journal/wal/shm-suffixed. It's a **new distinct path per website origin visited** — the browser creates a `storage/default/<origin>/` directory per site, and browsing enough tabs in a burst produces 50+ distinct paths under yet another naming convention.

**Why this didn't get its own path-pattern exclusion**: patching this specific pattern would almost certainly just delay a fifth one (IndexedDB, Cache API storage, service workers...). Four fixes in, chasing individual naming conventions stopped looking like "closing gaps" and started looking like an unwinnable, open-ended list.

**The actual fix: exempt the process, not the path.** A small, runtime-managed trusted-binary list, keyed by **SHA-256 hash, not path** (a path-based allowlist is trivially spoofable), exempts the rapid-write *counter specifically* for vouched-for binaries. Everything else — signature matching, YARA/heuristics, entropy, fuzzy hashing, sensitive-path check, self-delete detection — still fully applies to a trusted binary; only this one volume-based signal is suppressed, and only for an exact, cryptographically identified binary.

```bash
sha256sum /opt/zen-browser-bin/zen-bin
./userspace/avctl/avctl trust add <hash> "Zen Browser"
```

**Why this over the alternatives**: raising the global threshold weakens detection against *every* process, not just browsers. A smarter signal (extension diversity, entropy-of-writes) is a genuinely better long-term answer but a much bigger lift than this project's scope justified once four real incidents made the tradeoff concrete. Trusted-process exemption is also the standard real-world EDR pattern for this exact problem (publisher/hash allowlisting).

## Other caveats

- `WRITE_OPEN_THRESHOLD` (50 distinct paths/2s) is still a tunable guess, not derived from real ransomware sample behavior — legitimate tools that touch many distinct files fast (archive extraction, `git clean`, a fresh `npm install`) can plausibly still false-positive.
- See [[Evasion Findings]] finding #4 for what happened when this heuristic was actually attacked: a fixed-window implementation bug (discrete reset) was found and fixed via a true sliding window, but pacing writes *beyond* the window remains an inherent, unfixable-by-any-finite-counter limitation.

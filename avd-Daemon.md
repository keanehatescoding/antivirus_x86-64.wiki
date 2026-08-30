# avd Daemon (`userspace/avd/`)

The root-privileged scanning/quarantine daemon. Receives scan requests over Generic Netlink from the kernel module (see [[Netlink Protocol]]), loads `rules/*.yar` and `corpus/fuzzy_hashes.txt`/`corpus/tlsh_hashes.txt` at startup, and answers with a verdict.

| File | Purpose |
|---|---|
| `avd.c` | main daemon: netlink registration, scan pipeline, quarantine, control socket |
| `sha256.c/.h` | self-contained SHA-256, used only for on-demand scans (no kernel-precomputed hash for those) — verified against FIPS 180-4 known-answer vectors |
| `tlsh_core.h/.c` | from-scratch, pure-C port of upstream trendmicro/tlsh's algorithm — see "Why TLSH is vendored" below |
| `tlsh_diff_table.h` | the `h_distance()` lookup table, extracted verbatim (by script, not retyped) from upstream's generated source |
| `tlsh_shim.h/.c` | plain-C bridge from `tlsh_core`'s `update()`/`final()` API to `avd.c`'s fd-hashing usage |

## Scan pipeline

1. **Weighted YARA scoring** across `rules/*.yar` — see [[Detection Rules]] for the rule tiers and the override-tier convict-alone mechanism.
2. On a YARA miss, **fuzzy-hash similarity**: ssdeep first, then TLSH if ssdeep didn't match either.
3. **On any MALICIOUS verdict**, the file is quarantined (moved to `/var/lib/av-quarantine/`, `chmod 0000`) — since v1.0.0.

## Quarantine and TOCTOU protection

Between `avd` scanning a file and quarantining it, there's a window where something with write access to a parent directory could swap the path for a symlink pointing elsewhere. `handle_scan_request()` opens the file **once**, at the very start, before scanning begins, and every subsequent step (YARA scan, fuzzy-hash check, quarantine) reads through that same fd rather than re-resolving the path string.

`quarantine_file()` creates the quarantine copy via `linkat(fd, "", AT_FDCWD, dest, AT_EMPTY_PATH)`, linking a new directory entry to the fd's underlying inode directly rather than walking the path again — immune to a same-directory swap regardless of what the swap points at. (A plain `rename()` through `/proc/self/fd/N` looks equivalent but was tried first and doesn't work: it always fails with `EXDEV` on this kernel, since the source is treated as living on procfs for the cross-device check. `linkat()` + `AT_EMPTY_PATH` is the primitive that actually targets the fd's real inode.)

`linkat()` can still fail for reasons unrelated to a swap — `EXDEV` if the quarantine directory is on a different filesystem, or `ENOENT` if the file's link count already hit zero (an `unlink()`-then-replace race). Either failure falls back to copying the fd's content directly, which is just as immune to the swap.

What neither method covers is removing the **original** from its old location afterward — `unlink()` has no fd-based equivalent, so that step re-walks the path, but gets an identity re-check (`fstat()` on the fd vs. a fresh `lstat()` on the path) immediately before it fires, refusing on a mismatch and logging `possible symlink swap`. This is risk-reduction, not elimination, for this one step: a failure here only means the original wasn't also cleaned up from its old location, never that the wrong content got quarantined.

## Why TLSH is vendored pure C instead of linked against `libtlsh`

Upstream trendmicro/tlsh's only public API is a C++ class (`Tlsh`) with no `extern "C"` interface at all. An earlier version of this project carried a small C++ shim compiled with `$(CXX)` purely to bridge to it, which also had to work around real distro drift: Arch/CachyOS's `tlsh` package installs its header under `/usr/include/tlsh/tlsh.h`, Debian/Ubuntu's `libtlsh-dev` installs it flat at `/usr/include/tlsh.h`, with a decade of API/behavior skew between the two distros' shipped versions (3.4.4 vs 4.12.0).

Rather than carry that C++-only system dependency indefinitely, TLSH's algorithm is now ported from upstream source into `tlsh_core.h`/`tlsh_core.c` — plain C99, no external library, validated byte-for-byte against the system's real `libtlsh` across a range of file sizes before it replaced the shim. This implements only upstream's default/compact digest format (128 buckets, 1-byte checksum, no version prefix) — the one every distro package tested actually produces; upstream's `BUCKETS_256`/`CHECKSUM_3B`/version-prefixed variants are out of scope. This project has no C++ code left; `userspace/avd/Makefile` builds entirely with `$(CC)`.

## Tuning / thresholds (starting points, not tuned values)

| Constant | Value | Meaning |
|---|---|---|
| ssdeep fuzzy-match threshold | 60/100 | similarity score above which a fuzzy corpus entry convicts |
| `TLSH_MATCH_MAX_DIFF` | 30 | TLSH distance below which a corpus entry convicts (lower = more similar; 0 = identical) |

Both were picked to sit with real margin above/below measured baselines in testing (see [[Testing]]), not against an actual malware corpus with known variant families — real-world tuning is explicitly out of scope for this project.

## Control socket, benchmarking, structured logs

See [[avd Socket Protocol]] for the management channel `avctl`/`av-gui` use (status, verdict history, quarantine list/restore/delete, on-demand scan). Performance benchmarking (`tests/benchmark.sh`) and structured `dmesg` log format are covered in [[Testing]] and [[Kernel Module]] respectively.

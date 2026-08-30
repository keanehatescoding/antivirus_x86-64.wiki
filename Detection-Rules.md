# Detection Rules and Corpora

`avd` loads every `*.yar`/`*.yara` file from `rules/` at startup and scans each file that doesn't already match a kernel-side signature, using **weighted YARA scoring** against a 100-point threshold, with a small **override tier** that convicts alone regardless of score. See [[avd Daemon]] for where this sits in the scan pipeline.

## `rules/test.yar` (v0.3.0)

Sample rules used for testing `avd` itself: an EICAR string match and a toy reverse-shell pattern. `weight=100, override=true` on both — explicit test fixtures meant to definitively trigger, not weak corroborating signals.

## `rules/heuristics.yar` (v0.4.0)

API import heuristics using YARA's `elf` module (checks the dynamic symbol table directly rather than raw string matching — only fires on genuine imports, not the name appearing anywhere in the file): `ptrace`, `memfd_create`, `mprotect`, `dlopen`, plus a compound rule. Individually weak signals (weight 5–40). Real testing killed `zsh`/`sh`/`uwsm` on single weak matches before weighted scoring existed — see the v0.9.1 override-tier fix under [[Evasion Findings]] finding #3.

**Expect false positives**: legitimate tools that use `ptrace` (`strace`, a debugger) or `memfd_create` (some package managers, `systemd`) will also match. Single-heuristic detection isn't production-ready without later layers (entropy, fuzzy hashing, behavioral correlation) to corroborate.

## `rules/elf_analysis.yar` (v0.5.0)

ELF structural analysis: no section headers, executable stack, RWX segments, entry point outside `.text`.

- `No_Section_Headers` and `Executable_Stack` carry `override=true` — convict alone, verified clean against real samples.
- `Entry_Point_Outside_Text` does **not** — confirmed false positive on `uwsm` in real testing.
- `Has_RWX_Segment` does **not** — never verified against a real sample.

Verified against a **genuinely packed binary** (UPX), not just a synthetic test case.

## `rules/entropy.yar` (v0.6.0)

Whole-file and per-section Shannon entropy, threshold 7.0/8.0 — calibrated against real samples. Two deliberately complementary rules, not redundant: `High_Overall_Entropy` catches packers that strip sections (like UPX); `High_Entropy_Section` catches packers that keep section headers but hide high-entropy content in one. Neither alone covers both cases.

## Fuzzy-hash corpora (v0.7.0 / TLSH)

On a YARA miss, `avd` tries fuzzy-hash similarity: **ssdeep first, then TLSH** if ssdeep didn't match either.

| Corpus | File | Format | Match direction |
|---|---|---|---|
| ssdeep (CTPH) | `corpus/fuzzy_hashes.txt` | `hash,name` | higher score = more similar (threshold 60/100) |
| TLSH | `corpus/tlsh_hashes.txt` | same convention | **lower diff = more similar** (0 = identical; threshold 30) |

The seed entries in both corpora are test fixtures, not real malware — add real sample hashes once testing against actual threats. See [[avd Daemon]]'s tuning section for the threshold rationale, and [[Evasion Findings]] #2 for how much modification actually breaks fuzzy matching.

## Testing every layer

Step-by-step manual reproduction for each rule tier (heuristics, ELF analysis, entropy, fuzzy hashing, TLSH) is in [[Testing]].

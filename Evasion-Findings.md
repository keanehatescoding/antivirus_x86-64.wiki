# Evasion Findings (v0.9.0)

Adversarial testing against the engine itself. Reproduce with:

```bash
# three run standalone, no kernel module needed:
tests/evasion/test_dynamic_symbol_evasion.sh
tests/evasion/test_fuzzy_evasion.sh
tests/evasion/test_entropy_dilution_evasion.sh

# needs the live module and root:
sudo insmod av/av.ko
sudo tests/evasion/test_slow_drip_evasion.sh
```

**Headline result**: 3 of 4 techniques evaded their specific target layer, but **the layering itself held** — evading `entropy.yar` on a padded, packed binary did not evade `elf_analysis.yar` running against the same file. That's the central validation of treating detection as several independent checks rather than one big score.

## 1. Dynamic symbol resolution vs. API import heuristics

Resolving `ptrace` at runtime via `dlopen("libc.so.6")` + `dlsym(...)` instead of linking it directly leaves no direct import entry for `rules/heuristics.yar`'s `Imports_Ptrace` rule to find — verified with `objdump -T` (no `ptrace` entry) and a `yara` run (no match).

**Nuance**: `Imports_Dlopen` (explicitly marked "very low confidence, do not alert alone") still fires — evasion techniques can leave their own fingerprints. A more sophisticated engine could build a meta-heuristic around "uses dynamic symbol resolution for a small number of specific functions" as its own weak-but-nonzero signal. Not implemented — discussion only.

## 2. Substantial modification vs. fuzzy hashing

Fuzzy hashing (CTPH/ssdeep) is designed to tolerate *minor* changes — v0.7.0 testing showed a few appended bytes scoring 100/100. This test checked the boundary: appending 50KB of random data to a ~16KB binary (roughly tripling its size) dropped similarity to 0/100 — full evasion.

**Expected, not a bug.** CTPH is a rolling-hash, block-based similarity measure designed to detect "basically the same file with small edits," not "shares some heritage." Real-world malware families substantially repacked/recompiled between variants will evade a fuzzy-hash corpus check the same way — exactly why fuzzy hashing is treated as one signal among several, not a standalone detector.

## 3. Entropy dilution vs. entropy analysis — the defense-in-depth test

The most important finding, testing the core design premise directly: **does evading one layer mean evading the engine?** The answer changed twice as the project evolved.

**Original result (any-match-convicts era)**: padding a UPX-packed binary with 500KB of zero bytes dilutes whole-file Shannon entropy below the 7.0 threshold — `High_Overall_Entropy` no longer fires. But the same padded file was still caught by `elf_analysis.yar` (`No_Section_Headers` + `Entry_Point_Outside_Text`), since zero-byte padding doesn't restore the section headers UPX stripped. **Evading the entropy check did not evade the engine.**

**Regression (v0.9.1 weighted-scoring era)**: after real testing killed `zsh`/`sh`/`uwsm` on single weak matches, detection moved to summed rule weights against a 100-point threshold. Re-scored: `No_Section_Headers`(55) + `Entry_Point_Outside_Text`(30) = **85**, below the new threshold. The fix for one real problem (false positives from single weak matches) silently broke this finding — evading entropy analysis now evaded the *whole pipeline*. A direct, mechanical tradeoff: making conviction harder in general makes every individual evasion easier by the same amount.

**Fix (override tier)**: rather than a global false-positive/false-negative tradeoff, a small, deliberately narrow set of rules — verified against both real positive and negative samples, no known false-positive history — carry `override=true` and convict alone regardless of aggregate score. `No_Section_Headers` and `Executable_Stack` qualify; `Entry_Point_Outside_Text` (the rule that false-positived on `uwsm`) and `Has_RWX_Segment` (never verified against a real sample) deliberately do not. Re-scored: `No_Section_Headers` alone now convicts via override — the numeric score is still 85/100, but `override=1` means it convicts regardless.

**The lesson**: a fix for one failure mode (false positives) can silently reintroduce a different one (false negatives) if you don't re-run adversarial tests after every change to scoring logic. Evasion testing needs to be re-run whenever detection logic changes.

## 4. Slow-drip modification vs. rapid-write behavioral heuristic

`behavior.c`'s rapid-write counter originally used a **fixed window**, not a true sliding window: once more than 2s had passed since the window started, the counter reset to 1 regardless of activity, discarding recent activity the instant a reset landed — a problem even for non-adversarial steady write streams that straddled a reset boundary, not just deliberate evasion.

**Fixed** by `sliding_window_note()`: each tracked write carries its own timestamp and individually ages out after `WRITE_OPEN_WINDOW_MS`, rather than the whole window being wiped in bulk. Verified live: a steady ~66 files/sec stream (150 distinct files, ~15ms apart, spanning past the old 2000ms reset point with no pauses) now correctly trips at exactly the 51st distinct file — the old implementation could not have caught this.

**What's still not fixed — and can't be, by a windowed counter alone**: `tests/evasion/test_slow_drip_evasion.sh` (40-file bursts, 5 bursts, paced 2.1s apart — 100ms beyond the 2-second window) against the current sliding-window implementation still produces **no** kill despite 200 files modified total. This is not the discrete-reset bug reappearing — `sliding_window_note()` retains an entry while `age <= window_ms` (inclusive), so it legitimately forgets a write only once its age strictly exceeds the window. An adversary pacing exactly at the boundary would still land inside the inclusive `<=` and get counted; it's specifically pacing *beyond* the window that evades in this tested configuration.

**Generalizable point**: any positive, finite window/threshold pair — sliding or fixed, whatever the specific values — remains evadable by pacing slowly enough relative to that configuration. No amount of window-size or threshold tuning closes this off entirely, only shifts where the evasion threshold sits. Closing it fully would need a different class of mechanism (tracking total volume over a much longer horizon, or a behavioral signal beyond simple event counting).

## Overall takeaways

- Every individual detection layer has a known, demonstrable evasion — expected and honest, no technique here is unbeatable.
- The one deliberately-designed defense (layering independent checks) held up under direct testing (#3) — evading entropy analysis did not evade the structural analysis running alongside it.
- #4 is the one case where re-testing after a fix changed the picture: the *implementation* half (discrete-reset window) had a known structural fix, confirmed by re-verification — but doing so exposed the *inherent* half underneath (deliberate pacing at/under the rate limit) as the same category of unfixable-by-this-technique-alone limitation as #1 and #2.

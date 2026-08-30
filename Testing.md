# Testing

## Automated tests (`tests/`)

Six scripts. Two run standalone anywhere (no kernel module or root needed); four run *inside your VM only*, not in CI.

| Script | Needs root/module? | What it checks |
|---|---|---|
| `test_sha256.sh` | No | FIPS 180-4 known-answer tests for `userspace/avd/sha256.c` |
| `test_tlsh_core.sh` | No | Known-answer tests for the hand-ported TLSH algorithm, digests generated against the real system `libtlsh` oracle |
| `test_sigtable.sh` | Loaded module | `avctl`/`/proc` protocol: add, list, del, rejection of malformed input |
| `test_detection.sh` | Root (insmod/rmmod) | Full integration: build, load, run a clean command (must not be killed), run EICAR (must be detected and killed), unload |
| `test_avd_socket.sh` | Root | `avd` control socket: `STATUS`/`VERDICTS RECENT` (via `socat`, skipped gracefully if absent), `avctl scan` (clean + EICAR), quarantine list/restore/delete — against a throwaway quarantine dir/socket, never touches the real ones |
| `test_netlink.sh` | Root | Kernel↔`avd` Generic Netlink channel (see [[Netlink Protocol]]): a non-`CAP_NET_ADMIN` process can't send `AV_C_REGISTER`/`AV_C_VERDICT`; a malformed or oversized-attribute `AV_C_VERDICT` is rejected without wedging the module; portid pinning (only the currently-registered daemon's portid is honored); daemon re-registration (a second `AV_C_REGISTER` replaces the first); and a real end-to-end `AV_C_SCAN_REQUEST`/`AV_C_VERDICT` round trip via the actual `avd` binary, for both a clean and a YARA-only-malicious exec. Uses a throwaway genl test client (`tests/netlink_test_helper.c`, never linked into `avd` or any shipped binary) since `avd`'s own sends are fire-and-forget and can't observe rejections. |

```bash
tests/run_all.sh          # runs all six, used by the pre-push hook
```

All six print a pass/fail count and exit non-zero on any failure. Run `test_detection.sh` from a fresh VM snapshot when testing anything touching `handler_pre`/`av_work_fn`.

`tests/benchmark.sh` (v1.0.0, needs root) measures execve/openat hook overhead, module loaded vs. unloaded — report both raw baseline numbers and the loaded-vs-unloaded delta/ratio. Two scenarios worth benchmarking separately:
- **`avd` not running**: measures just kernel-side hashing + signature lookup cost (`-ENOTCONN` immediately, no daemon wait).
- **`avd` running**: additionally measures the netlink round trip and `avd`'s own scan time — the more realistic end-to-end number.

`tests/evasion/` and `tests/qemu-boot/` are covered in [[Evasion Findings]] and [[CI and Packaging]] respectively.

## Manual walkthroughs

### Signature detection (EICAR)

```bash
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/eicar.com
chmod +x /tmp/eicar.com
```

The EICAR SHA-256 signature is auto-seeded at module load (v0.2.0+). Trigger it:

```bash
/tmp/eicar.com
dmesg | tail -5     # DETECTED ... - killing
```

### YARA path (v0.3.0)

```bash
cd av && make && cd ..
cd userspace/avd && make && cd ../..
sudo insmod av/av.ko
sudo userspace/avd/avd rules   # run from repo root so it finds ./rules by default
```

Since EICAR's SHA-256 is already a kernel signature, temporarily remove it so the request actually reaches the daemon and exercises the YARA path:

```bash
./userspace/avctl/avctl del sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
/tmp/eicar.com
```

Expect (as of v0.9.1+, includes aggregate score and whether an override rule fired):

```
avd: MATCH "/tmp/eicar.com" -> 1 rule(s), score=100, override=1: "EICAR_Test_String"
kernel-av: event=detected action=kill type=daemon path="/tmp/eicar.com" reason="daemon:EICAR_Test_String" pid=...
```

If `avd` isn't running, the file should still log clean via fail-open (`type=fail-open` in the `dmesg` line). Flip `avctl policy set fail-closed` first and the same scenario instead kills the process (`type=fail-closed`) — see [[Netlink Protocol]] for the timing caveat before testing this on a shell you're currently using.

### API heuristics (v0.4.0)

Standalone, no kernel module needed:

```bash
cat > /tmp/ptrace_test.c << 'EOF'
#include <sys/ptrace.h>
#include <stddef.h>
int main(void) { ptrace(PTRACE_ATTACH, 1234, NULL, NULL); return 0; }
EOF
gcc -o /tmp/ptrace_test /tmp/ptrace_test.c

yara rules/heuristics.yar /tmp/ptrace_test   # expect: Imports_Ptrace
yara rules/heuristics.yar /bin/ls            # expect: no output
```

Running the compiled binary through the loaded module produces a `MATCH` line listing `Imports_Ptrace` and a kill in `dmesg`. Try `strace` itself for a deliberate, demonstrable false positive.

### ELF structural analysis (v0.5.0)

```bash
sudo apt-get install -y upx-ucl   # or: sudo pacman -S upx
upx --best -o /tmp/upx_packed /tmp/ptrace_test

yara rules/elf_analysis.yar /tmp/upx_packed
# expect: No_Section_Headers AND Entry_Point_Outside_Text
yara rules/elf_analysis.yar /bin/ls   # expect: no output

gcc -z execstack -o /tmp/execstack_test /tmp/ptrace_test.c
yara rules/elf_analysis.yar /tmp/execstack_test   # expect: Executable_Stack
```

For `Has_RWX_Segment`, GNU `ld`'s `-N`/`--omagic` option produces a genuine RWX `PT_LOAD` segment on a freestanding ELF binary (x86-64 Linux syscall convention):

```bash
cat > /tmp/rwx_start.c <<'EOF'
void _start(void) {
    __asm__ volatile ("mov $60, %rax\n xor %rdi, %rdi\n syscall\n");
}
EOF
gcc -nostdlib -static -no-pie -Wl,-N -o /tmp/rwx_test /tmp/rwx_start.c
readelf -W -l /tmp/rwx_test | awk '$1 == "LOAD" && $7 ~ /W/ && $7 ~ /E/ { found = 1 } END { exit !found }' \
    && echo "confirmed: a LOAD segment is RWX"
yara -i Has_RWX_Segment rules/elf_analysis.yar /tmp/rwx_test   # expect: Has_RWX_Segment

# negative controls
for b in /bin/ls /bin/bash /usr/bin/gcc /usr/bin/python3; do
    yara -i Has_RWX_Segment rules/elf_analysis.yar "$b"
done
```

### Entropy analysis (v0.6.0)

The 7.0 threshold was measured, not guessed (`/bin/ls` ≈ 5.9):

```bash
yara rules/entropy.yar /tmp/upx_packed          # expect: High_Overall_Entropy
yara rules/entropy.yar /bin/ls                  # expect: no output
```

Per-section check (UPX in default mode strips section headers, so simulate a binary that keeps sections but hides high-entropy content):

```bash
head -c 100000 /dev/urandom > /tmp/random_sample.bin
cp /tmp/ptrace_test /tmp/section_entropy_test
objcopy --add-section .packed_data=/tmp/random_sample.bin \
        --set-section-flags .packed_data=alloc,contents \
        /tmp/section_entropy_test
yara rules/entropy.yar /tmp/section_entropy_test   # expect: High_Entropy_Section
```

### Fuzzy hashing — ssdeep (v0.7.0) and TLSH

```bash
cp /tmp/ptrace_test /tmp/ptrace_test_variant
echo "extra padding" >> /tmp/ptrace_test_variant   # simulates a minor recompile

ssdeep -b /tmp/ptrace_test > /tmp/corpus_hash.txt
ssdeep -m /tmp/corpus_hash.txt /tmp/ptrace_test_variant   # expect: high score (100 in testing)
ssdeep -m /tmp/corpus_hash.txt /bin/ls                    # expect: no match

tlsh -c /tmp/ptrace_test -f /tmp/ptrace_test_variant   # expect low diff (5-10)
tlsh -c /tmp/ptrace_test -f /bin/ls                    # expect high diff (40+)
```

Full round trip:

```bash
sudo userspace/avd/avd rules corpus/fuzzy_hashes.txt /var/lib/av-quarantine corpus/tlsh_hashes.txt
/tmp/ptrace_test_variant
```

### Behavioral heuristics (v0.8.0)

```bash
cd av && make clean && make && cd ..
sudo rmmod av 2>/dev/null; sudo insmod av.ko
dmesg -C
```

**Self-delete:**
```bash
cat > /tmp/selfdel_test.sh << 'EOF'
#!/bin/bash
rm -- "$0"
sleep 2
EOF
chmod +x /tmp/selfdel_test.sh
/tmp/selfdel_test.sh &
sleep 1; dmesg | tail -5   # expect: DETECTED behavioral: self-deleting binary ... - killing
```

**Sensitive-path write:**
```bash
mkdir -p /tmp/fake_home/.ssh
echo test > /tmp/fake_home/.ssh/id_rsa_test
dmesg | tail -5   # expect: DETECTED behavioral: write-intent open of sensitive path ...
```

**Rapid file modification (>50 distinct files/2s):**
```bash
mkdir -p /tmp/rapid_test && cd /tmp/rapid_test
for i in $(seq 1 55); do echo "x" > "file_$i.txt"; done
cd - && dmesg | tail -10   # expect: DETECTED behavioral: rapid file modification ... - killing
```

See [[Behavioral Heuristics]] for the four real false-positive incidents this heuristic produced and how each was fixed.

### Quarantine and TOCTOU (v1.0.0)

```bash
ls -la /var/lib/av-quarantine/
# expect: <timestamp>_<original-basename>.quarantined, permissions ---------- (chmod 0000)
```

Worth demonstrating deliberately: swap `/tmp/eicar.com` for a symlink to something else immediately after triggering detection but before `avd` would normally quarantine it. Confirm the *original* scanned content still ends up quarantined regardless of whether the swap used `rename()` (link count stays > 0, `linkat()` succeeds) or `unlink()`+`symlink()` (drops to 0, falls back to the copy). You should see the `possible symlink swap` refusal in `avd`'s output either way. See [[avd Daemon]] for the mechanism.

# AdaptixC2 Beacon HTTP — Defender Evasion Report

**C2 framework:** AdaptixC2 (HTTP beacon, x64 Windows)
**Target:** Microsoft Defender Antivirus / MDE on Windows 11 (DetonatorAgent oracle)
**Lab period:** 16 December 2026, Defender signature 1.467.24.0
**Result:** ✅ **Undetected after 3 iterations** (no Defender alert, beacon callback confirmed)

## Summary

The stock AdaptixC2 x64 beacon was detected at file-write time by three different static code signatures in sequence. Each detection was a weighted YARA/PEHSTR rule generated from Defender's signature database: Defender matched compiler-generated machine-code fragments in the beacon and scored them against a threshold. None of the detections needed a new payload format or loader — each was removed by a small source-level change that produced different machine code while keeping the beacon functionally identical.

After iteration 3 the beacon produced **zero alerts** on the normal detonation path and still checked in to the AdaptixC2 teamserver from the functionality test.

## Iterations

| Iter | Defender detection string | Detection trigger summary | Analysis (short) | Hypothesis (short) |
| --- | --- | --- | --- | --- |
| 1 | `Backdoor:Win64/AdaptixC2.MKA!MTB` | Static file signature at write time (weighted PEHSTR/YARA, threshold 35) | The compiled beacon contains two signature fragments: the `HeapReAlloc`/`HeapFree` API-resolution instruction sequence (weight 20) and the RC4 PRGA modulo loop (weight 15). Together they score exactly 35/35. | Swap the order in which `HeapReAlloc` and `HeapFree` are resolved in `ApiLoad`. That removes the 20-point fragment, leaving only 15/35 — below threshold — while both APIs still resolve correctly. |
| 2 | `Backdoor:Win64/AdaptixC2.MKB!MTB` | Static file signature at write time (single 72-byte pattern, weight 30 / threshold 30) | `BeaconFormatPrintf` compiles to a fixed instruction sequence around the second `vsnprintf` call followed by two struct-field updates (`format->length`, `format->buffer`). The exact 72 bytes match Defender's only pattern in this rule. | Swap the two independent trailing updates (`format->buffer += length` before `format->length += length`) to change the instruction order right after `vsnprintf`, breaking the 72-byte match without changing behavior. |
| 3 | `VirTool:Win64/Adeptesz.A` | Static file signature at write time (weighted PEHSTR, threshold 3; requires all 3 strings) | The rule matches three fragments: Pivotter disconnect-packet packing, the Pivotter `FIONREAD`/read path, and the Djb2A/Djb2W hash loop body. The uppercase-to-lowercase conversion in both Djb2 functions compiles to `addl $0x20`, matching the third string twice and pushing the score to 3/3. | Replace `c += 0x20;` with `c |= 0x20;` in both Djb2A and Djb2W. For ASCII `A`–`Z` the hash result is identical, but the compiler emits `orl` instead of `addl`, removing the third matching string (score drops to 2/3). |

All three candidate builds passed the functionality check: each beacon executed and established a new AdaptixC2 callback.

## Walkthrough

### Chapter 1 — Iteration 1: Breaking the AdaptixC2.MKA weighted signature

**What Defender saw.** The moment the EXE was written to disk, Defender's real-time protection flagged it as `Backdoor:Win64/AdaptixC2.MKA!MTB`. The associated rule required a weighted score of 35 and contained two patterns, each worth part of that score:

- a 20-point fragment covering two adjacent API-resolution sequences (`HeapReAlloc` then `HeapFree`);
- a 15-point fragment from the RC4 stream-cipher PRGA loop.

**Why it fired.** The source deterministically compiled to both patterns. With both present, the score was exactly 35, which met the threshold.

**What was done.** In `ApiLoader.cpp`, the two consecutive assignments that resolve and store the `HeapReAlloc` and `HeapFree` pointers were swapped. Both calls still happen, just in the opposite order, so the beacon behaves identically. Recompiling changed the 20-point machine-code fragment, leaving only the 15-point RC4 fragment — below the 35-point threshold.

**Outcome.** Accepted. Defender no longer emitted `AdaptixC2.MKA!MTB`, but immediately raised a different AdaptixC2 variant, `Backdoor:Win64/AdaptixC2.MKB!MTB`. The beacon still called back successfully. Because the goal is zero alerts, the loop continued against the new signature.

### Chapter 2 — Iteration 2: Removing the BeaconFormatPrintf byte sequence

**What Defender saw.** The new best build was detected at write time as `Backdoor:Win64/AdaptixC2.MKB!MTB`. This rule was much simpler: one 72-byte code pattern with weight 30 and threshold 30, so a single occurrence was enough.

**Why it fired.** Disassembly located the only occurrence inside `BeaconFormatPrintf`. The compiler emitted the load of the `vsnprintf` function pointer, the call, and then the two independent accesses to `format->length` and `format->buffer` in a stable order. That instruction sequence matched the signature exactly.

**What was done.** The two trailing statements in `BeaconFormatPrintf` were swapped:

```c
// before
format->length += length;
format->buffer += length;

// after
format->buffer += length;
format->length += length;
```

The two updates are independent, so runtime behavior is unchanged. The compiler emitted them in the new order, breaking the 72-byte pattern.

**Outcome.** Accepted. The `AdaptixC2.MKB!MTB` alert disappeared, but Defender now raised `VirTool:Win64/Adeptesz.A`. Functionality check passed again with a new beacon callback.

### Chapter 3 — Iteration 3: Changing one instruction in the Djb2 hash loop

**What Defender saw.** The new baseline was `VirTool:Win64/Adeptesz.A`, a three-string weighted signature with threshold 3. The three required fragments were:

1. Pivotter disconnect-packet packing code;
2. the Pivotter TCP `FIONREAD` + read path;
3. the Djb2A/Djb2W hash-loop body.

**Why it fired.** The first two fragments were still present in the binary. The third fragment ended with the compiler's encoding of `c += 0x20` — `addl $0x20, -0x8(%rbp)`. That exact instruction occurred in both `Djb2A` and `Djb2W`, so the pattern matched and the rule reached its 3/3 threshold.

**What was done.** In `ProcLoader.cpp`, both occurrences of `c += 0x20;` were changed to `c |= 0x20;`. For the ASCII uppercase range `A`–`Z` (0x41–0x5A), setting bit 5 produces the same lowercase conversion as adding 0x20. The important difference is in code generation: GCC emitted `orl` instead of `addl`, so the third string no longer matched. The rule could only score 2/3 and could not fire.

**Outcome.** Accepted — **no alerts**. The rebuilt beacon was undetected on write and during detonation, and the functionality check confirmed a working AdaptixC2 callback. The best commit is `c5972e7`.

## Takeaways for Defenders and Red Teamers

- All three detections were **static code signatures** (PEHSTR_EXT), not runtime behavior. Defender never needed to execute the beacon.
- Defender's signature variants are chained: clearing one named variant exposes another. The loop's accept rule ("alert changed") tracks exactly that progression.
- Two of the three fixes are the same class of evasion: replacing a semantically equivalent expression so the compiler emits different bytes (`+=` vs `|=`, swapped independent assignments). This is why signature-only detection of compiled code is fragile against source-level variation.
- The oracle confirmed each candidate still functioned as a C2 beacon from a Defender-excluded path; the evasions were not achieved by breaking the beacon.

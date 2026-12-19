# Havoc Demon x64 — Defender Evasion Report

**C2 framework:** Havoc (Demon x64 beacon, `demon.x64.exe`)
**Target:** Microsoft Defender Antivirus / MDE on Windows 11 (DetonatorAgent oracle)
**Lab period:** 17 December 2026, Defender signature 1.467.24.0
**Result:** ✅ **Undetected after 3 iterations** (no Defender alert, beacon callback confirmed)

## Summary

The default Havoc Demon beacon was detected at file-write time by three successive static signatures. All three targeted compiler-generated machine code inside the beacon's cryptography and key-generation routines — not string constants or packer features. Each change was a behavior-preserving rewrite of a small C function or loop so that GCC emitted different instructions while the AES encryption and key handling remained identical.

After iteration 3 the Demon beacon produced **zero Defender alerts** and still checked in to the Havoc teamserver.

## Iterations

| Iter | Defender detection string | Detection trigger summary | Analysis (short) | Hypothesis (short) |
| --- | --- | --- | --- | --- |
| 1 | `Backdoor:Win64/Havoc.AJ!MTB` | Static file signature at write time (weighted PEHSTR/YARA, threshold 4) | Two AES code fragments score the threshold: the AES-CTR buffer XOR loop (weight 2) and the inlined AES `xtime`/MixColumns arithmetic sequence `sar dl,7; and edx,0x1b; ... xor` (weight 2). The unmodified Demon build contains both. | Replace the arithmetic `xtime` in `AesCrypt.c` with a 256-entry constant lookup table for GF(2^8) multiplication by 2. Results stay identical, but GCC no longer emits the `sar/and/xor` sequence, dropping the score to 2/4. |
| 2 | `Trojan:Win64/Havoc.KK!MTB` | Static file signature at write time (weighted PEHSTR/YARA, threshold 35) | The rule needs 35 points: AES CTR keystream XOR loop (20), AES `AddRoundKey` byte-XOR loop (10), and the default Spawn64 `C:\Windows\System32\notepad.exe` string (5). All three are present. | Flatten `AddRoundKey` from nested 4×4 loops into one 16-byte loop over contiguous state memory. AES semantics are unchanged, the compiled loop structure changes, and the 10-point pattern disappears (max 25 < 35). |
| 3 | `Trojan:Win64/Havoc.MK!MTB` | Static file signature at write time (weighted PEHSTR/YARA, threshold 35) | The rule matches two fragments: two consecutive indirect `RtlRandomEx` calls in `RandomNumber32` (weight 20) and a 32-iteration AES key-generation loop in `DemonMetaData` that reloads `Instance->Config.AES.Key` on every iteration (weight 15). Together they score 35. | Hoist `Instance->Config.AES.Key` and `Instance->Config.AES.IV` into local pointers before the key/IV generation loops. The loops no longer reload through `Instance` each iteration, removing the 15-point pattern; score drops to 20/35. |

All candidate builds passed the functionality check: each beacon executed and checked in to the Havoc teamserver.

## Walkthrough

### Chapter 1 — Iteration 1: Breaking the AES `xtime` fingerprint

**What Defender saw.** On file write, Defender raised `Backdoor:Win64/Havoc.AJ!MTB`. The threat rule required 4 points from two high-accuracy code-fragment strings, each worth 2 points:

- the AES-CTR keystream XOR loop (`mov dl,[rsp+rdx+0x30]; xor [r13],dl`);
- the inlined AES `xtime`/MixColumns arithmetic (`sar dl,7; and edx,0x1b; ... xor`).

**Why it fired.** Both fragments are compiler output from the standard AES implementation in `payloads/Demon/src/crypt/AesCrypt.c`. Because the rule threshold is 4 and there are only two strings, both had to be present — and both were.

**What was done.** The arithmetic `xtime` helper was replaced with a 256-entry precomputed `XTIME` lookup table for multiplication by 0x02 in GF(2^8). Calling `XTIME[x]` returns the same value as the old shift/XOR formula, so all AES results stay identical. The compiler no longer emits the `sar`/`and`/`xor` instruction sequence at the MixColumns call sites.

**Outcome.** Accepted. `Havoc.AJ!MTB` disappeared, but Defender immediately raised `Trojan:Win64/Havoc.KK!MTB`. Beacon callback confirmed.

### Chapter 2 — Iteration 2: Flattening `AddRoundKey`

**What Defender saw.** The new baseline was `Trojan:Win64/Havoc.KK!MTB`, a weighted rule with threshold 35. Its available points were:

- `$x_10_2` (10 points): compiled AES `AddRoundKey` byte-XOR loop;
- `$x_20_1` (20 points): AES-CTR keystream XOR loop;
- `$x_5_3` (5 points): the literal string `C:\Windows\System32\notepad.exe` from the default Spawn64 profile.

**Why it fired.** Iteration 1 changed `xtime`, but the other two AES code patterns and the `notepad.exe` path remained. With 10 + 20 + 5 = 35, the rule still fired.

**What was done.** `AddRoundKey` was rewritten from two nested loops over the 4×4 state matrix into a single loop over the contiguous 16-byte state array:

```c
((PUINT8)state)[idx] ^= RoundKey[(round * AES_BLOCKLEN) + idx];
```

Because `state_t` is already a contiguous 4×4 byte block, the output is byte-for-byte identical. The compiled loop no longer matches the 10-point signature, so the maximum possible score becomes 25 — below threshold.

**Outcome.** Accepted. `Havoc.KK!MTB` was replaced by `Trojan:Win64/Havoc.MK!MTB`. Beacon callback confirmed.

### Chapter 3 — Iteration 3: Hoisting pointers out of the AES key-generation loop

**What Defender saw.** The third baseline was `Trojan:Win64/Havoc.MK!MTB`, another 35-point weighted rule. Its first rule needed both of two patterns:

- 20 points for two consecutive indirect `RtlRandomEx` calls in `RandomNumber32`;
- 15 points for the 32-iteration loop in `DemonMetaData` that fills `Instance->Config.AES.Key` with random bytes.

**Why it fired.** The Demon binary is built at low optimization (`-O0`), so the key-generation loop reloads `Instance` and `Instance->Config.AES.Key` through global memory on every iteration. That emitted instruction sequence is exactly what the 15-point pattern captures. The 20-point `RandomNumber32` pattern was also present, reaching 35/35.

**What was done.** In `DemonMetaData`, the AES key and IV buffer pointers were cached in local `PBYTE` variables (`AesKey`, `AesIv`) before the loops, and the loops write through those locals. The pointers are not reassigned between allocation and the loops, so behavior is unchanged. The loop body no longer contains the repeated `Instance` dereference, removing the 15-point match; the maximum score is now 20.

**Outcome.** Accepted — **no alerts**. The rebuilt Demon beacon was undetected and the functionality check confirmed a Havoc teamserver callback. Best commit: `2b9dd8a`.

## Takeaways for Defenders and Red Teamers

- All three detections were static machine-code fingerprints in the **AES implementation and key-init code**, not in network traffic or runtime behavior. Defender flagged the file before it ever executed.
- The evasions did not weaken cryptography or break the beacon; they changed how the same logic compiled. A lookup table, a flattened loop and cached pointers produce different bytes with identical semantics.
- This shows the limits of pure byte-pattern signatures on compiled C code: minor refactoring of hot functions invalidates the fingerprint. Behavioral or network detections would not be affected by these changes, so they remain the stronger control.

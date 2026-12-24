# Mutagen-ICE — Defender Evasion Experiments Overview

This folder summarizes a series of automated evasion experiments against **Microsoft Defender Antivirus / Defender for Endpoint** on a Windows 11 lab VM. The tested targets were seven C2 frameworks and eight Windows x64 beacons (including both stageless and staged Metasploit Meterpreter). Mutagen-ICE is an optimization loop: it detonates the beacon, reads Defender's alert, asks an AI analyst to identify the exact detection trigger, has an implementer patch the beacon source in an isolated git worktree, rebuilds it, verifies that the beacon still checks in, and then detonates it again.

An iteration is **accepted** when Defender produces no alert or when the alert changes to a different detection. A changed alert does not mean "clean" yet, only that the previous signature was successfully broken. The loop stops when the beacon is completely undetected or when the analyst concludes that no further useful change is possible. Every accepted candidate also passed a functionality check: it was executed from a Defender-excluded directory and had to establish a real C2 callback.

The results below are a snapshot of Defender's engine and signatures from **16–19 December 2026** (platform 4.18.26110.10, signature versions 1.467.x). Detections change over time.

## Results at a Glance

| C2 / Plugin | Experiments run | Bypass iterations | Final result | Starting Defender alert | Final Defender alert | What was done |
| --- | ---: | ---: | --- | --- | --- | --- |
| **AdaptixC2** (Beacon HTTP) | 3 | 3 | **Undetected** | `Backdoor:Win64/AdaptixC2.MKA!MTB` | none | Broke three successive static code signatures by reordering API resolution, reordering struct-field updates after `vsnprintf`, and replacing `+= 0x20` with `\|= 0x20` in two Djb2 hash loops. |
| **Havoc** (Demon x64) | 3 | 3 | **Undetected** | `Backdoor:Win64/Havoc.AJ!MTB` | none | Broke three static signatures targeting compiled AES code and key-generation code: replaced arithmetic `xtime` with a lookup table, flattened `AddRoundKey`, and hoisted AES key/IV pointers out of the key-generation loops. |
| **Sliver** (Windows beacon) | 8 | 8 | **Undetected** | `Trojan:Win32/Gracing.I` | none | Disabled Garble symbol obfuscation (restoring the standard Go pclntab magic), then removed successive Defender string signatures by renaming Go protobuf types/getters and finally XOR-obfuscating the embedded protobuf descriptor and renaming the `sliverpb` Go package. |
| **Metasploit** (Meterpreter reverse HTTP x64) | 8 | 6 accepted, 2 rejected | **Undetected** | `HackTool:Win64/Meterpreter.A!dll` | none | Encrypted the appended payload in `SegmentHijacker` with a per-sample key, moved x64 decryption to CryptoAPI RC4 via a dynamically resolved stub, stored the ciphertext base64-encoded, randomized the template `PAYLOAD:` marker, replaced ROR13 with equivalent ROL19 in `block_api`, and runtime-XOR-encoded the loader's CryptoAPI strings. Eliminated all alerts while keeping the callback. |
| **Metasploit — staged** (Meterpreter reverse HTTP x64) | 2 | 2 | **Undetected** | `Trojan:Win32/Mikey.SE!MTB` | none | Scrubbed the template's unused `PAYLOAD:` marker from generated PEs across the segment appender/hijacker/injector paths, then changed the appended executable section from RWX to RX by removing `MEM_WRITE`. |
| **Merlin** | 1 (baseline) | 0 | **Already undetected** | none | none | Default agent produced no Defender alerts and checked in successfully. No source changes made. |
| **Mythic — Xenon** | 1 (baseline) | 0 | **Already undetected** | none | none | Default x64 HTTP beacon produced no Defender alerts and checked in successfully. No source changes made. |
| **Mythic — Nomad-X** | 1 (baseline) | 0 | **Already undetected** | none | none | Default beacon produced no Defender alerts and checked in successfully. No source changes made. |

**Totals:** 27 experiments across eight beacons (seven C2 frameworks). All eight targets ended with a fully undetected, functional beacon (AdaptixC2, Havoc, Sliver, Metasploit and Metasploit staged through bypasses; Merlin, Mythic Xenon and Nomad-X because their baselines were clean).

## Detection Layers Seen

The experiments hit three different kinds of Defender detection. This is useful when reading the individual reports:

1. **Static file signatures (YARA / PEHSTR_EXT).** Defender matches exact byte or instruction sequences in the file when it is written to disk. These are the most specific detections and were solved by changing the compiled code or embedded strings while keeping behavior identical.
2. **Emulation / unpacking signatures.** Defender can emulate a small decryptor stub, unpack the payload in memory, and then match the same static signatures against the reconstructed image. This defeated simple XOR and required scrubbing/re-encoding the actual signature-bearing loader code.
3. **Cloud / machine-learning classification (`!cl`, `!ml`, `!MTB`).** No fixed byte pattern is available. Defender scores the whole file — section layout, imports, entropy, entropy of embedded images, packer-like stubs, host-template metadata — and assigns a generic Trojan or HackTool label. Metasploit's stageless and staged runs both hit these verdicts after their named signatures were cleared; each dropped to zero alerts after removing its last concrete static feature.

A recurring lesson is that **accepted does not equal undetected**: breaking one signature often revealed the next one hidden behind it. That is why AdaptixC2, Havoc, Sliver and both Metasploit variants each required several iterations before reaching zero alerts.

## Individual Reports

- [`adaptixc2-beaconhttp-defender.md`](adaptixc2-beaconhttp-defender.md) — 3 iterations, undetected.
- [`havoc-defender.md`](havoc-defender.md) — 3 iterations, undetected.
- [`sliver-defender.md`](sliver-defender.md) — 8 iterations, undetected.
- [`metasploit-defender.md`](metasploit-defender.md) — 8 iterations, undetected.
- [`metasploit-staged-defender.md`](metasploit-staged-defender.md) — 2 iterations, undetected.
- [`merlin-defender.md`](merlin-defender.md) — baseline clean, no changes.
- [`mythic-xenon-defender.md`](mythic-xenon-defender.md) — baseline clean, no changes.
- [`mythic-nomadx-defender.md`](mythic-nomadx-defender.md) — baseline clean, no changes.

## How the Runs Went

### AdaptixC2 — three clean reorderings

Defender first flagged the beacon as `Backdoor:Win64/AdaptixC2.MKA!MTB` using a weighted static signature made of two code fragments: API resolution order for `HeapReAlloc`/`HeapFree` and an RC4 loop. Swapping two independent API-resolution lines removed one fragment and dropped the score below the threshold. Defender immediately answered with a new variant (`MKB!MTB`) built around a single 72-byte instruction sequence in the beacon's formatted-output function; swapping two independent pointer updates broke it. The third alert, `VirTool:Win64/Adeptesz.A`, matched a hash-loop instruction (`addl`); changing `c += 0x20` to `c |= 0x20` preserved the hash result but compiled to a different instruction (`orl`). The beacon then produced no alerts and still checked in.

### Havoc — AES code fingerprints

The Demon beacon was detected at write time as `Backdoor:Win64/Havoc.AJ!MTB` based on compiled AES routines. Replacing the arithmetic AES `xtime` function with a precomputed lookup table removed the first code pattern. The next alert, `Havoc.KK!MTB`, matched the AES `AddRoundKey` loop and a default `notepad.exe` path string; flattening `AddRoundKey` into one loop broke that pattern. The third alert, `Havoc.MK!MTB`, matched a key-generation loop that reloaded a pointer through a global structure on every iteration; hoisting the pointer into a local variable changed the generated loop and cleared the final alert.

### Sliver — symbol and descriptor cleanup

Sliver's first detection was special: Defender's Go-specific check saw a non-standard Go `pclntab` magic created by Garble obfuscation. Building without Garble restored the standard magic and moved the verdict to a series of `SuspGolang` string signatures. Those signatures were built from plaintext Go type and method names retained in the symbol table (`WindowsPrivilegeEntry`, `ChmodReq`, `PollIntervalReq`, `InvokeInProcExecuteAssemblyReq`, `PollInterval` and the `GetMAC` getter). Renaming each type while preserving the protobuf wire format removed one signature after another. The last alert, `VirTool:Win32/Sliver.A!MTB`, matched plaintext `sliverpb` identifiers across both the Go symbols and the embedded protobuf descriptor; XOR-encoding the raw descriptor at rest and giving the Go package a long innocuous name removed the remaining strings, leaving the beacon undetected.

### Metasploit — named signatures, then loader-string cleanup

Meterpreter started with `HackTool:Win64/Meterpreter.A!dll` matching the embedded `metsrv.x64.dll` in the appended PE section. XOR-encrypting the whole payload with a per-sample key and a position-independent decoder removed those on-disk bytes, but Defender's emulator recovered the payload and returned `HackTool:Win32/Meterpreter.A!dll`. A heavier two-pass decoder did not change that verdict (rejected), and the first attempt to force an external polymorphic loader failed to build (rejected).

The successful path replaced the pure-code XOR decoder with a CryptoAPI RC4 decryptor using hashed API resolution; that cleared the named Meterpreter signature and moved the alert to `Trojan:Win32/Mikey.SE!MTB`, which matched the stock template's leftover `PAYLOAD:` marker. Randomizing that marker moved detection into generic ML verdicts (`Sabsik`, `Rozena.CB!MTB`). Storing the RC4 ciphertext as base64 lowered the entropy profile, and replacing the `block_api` ROR-by-13 loop encoding with the equivalent ROL-by-19 encoding removed the exact `Rozena.CB!MTB` byte sequence. The final `Sabsik.EN.A!ml` verdict disappeared after the plaintext `advapi32.dll` and `CryptAcquireContextA`/`CryptImportKey`/`CryptDecrypt` strings in the loader stub were XOR-encoded per build and decoded at runtime before each call. The resulting EXE produced zero alerts and still checked in; the best commit is `9b515588`.

### Metasploit (staged) — template marker and RWX section

The staged reverse-HTTP Meterpreter beacon started with `Trojan:Win32/Mikey.SE!MTB`, which matched the unused `PAYLOAD:` literal inherited from the stock x64 template in the generated PE. A central scrub in the segment appender, hijacker and injector paths overwrote the marker with NUL bytes; that cleared the write-time signature and moved the alert to the launch-stage ML verdict `Trojan:Win32/Sabsik.FL.A!ml`, with the callback still working. Removing `MEM_WRITE` from the appended executable entrypoint section—changing it from RWX to RX—then dropped the file below the ML threshold, producing zero alerts while the stager still connected. Final best commit `3ff0770b`.

### Merlin — clean baseline

The Merlin agent was detonated once with the same Oracle and callback check. It triggered no Defender alert and checked in successfully as agent `4e39d231-fb40-447a-9e1f-ec5b5de332a9`. The loop therefore ended immediately with decision `goal_achieved` and made no source changes.

### Mythic (Xenon and Nomad-X) — clean baselines

Both Mythic beacons were detonated once with the same Oracle and callback check. Neither triggered any Defender alert, and both called back successfully. The loop therefore ended immediately without changing any code. These two rows are useful baselines: a beacon can be clean in this lab configuration even when older signatures target the same framework.

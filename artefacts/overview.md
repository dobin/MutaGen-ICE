# Mutagen-ICE — Defender Evasion Experiments Overview

This folder summarizes a series of automated evasion experiments against **Microsoft Defender Antivirus / Defender for Endpoint** on a Windows 11 lab VM. The tested targets were six C2 frameworks and their default Windows x64 beacons. Mutagen-ICE is an optimization loop: it detonates the beacon, reads Defender's alert, asks an AI analyst to identify the exact detection trigger, has an implementer patch the beacon source in an isolated git worktree, rebuilds it, verifies that the beacon still checks in, and then detonates it again.

An iteration is **accepted** when Defender produces no alert or when the alert changes to a different detection. A changed alert does not mean "clean" yet, only that the previous signature was successfully broken. The loop stops when the beacon is completely undetected or when the analyst concludes that no further useful change is possible. Every accepted candidate also passed a functionality check: it was executed from a Defender-excluded directory and had to establish a real C2 callback.

The results below are a snapshot of Defender's engine and signatures from **16–19 December 2026** (platform 4.18.26110.10, signature versions 1.467.x). Detections change over time.

## Results at a Glance

| C2 / Plugin | Experiments run | Bypass iterations | Final result | Starting Defender alert | Final Defender alert | What was done |
| --- | ---: | ---: | --- | --- | --- | --- |
| **AdaptixC2** (Beacon HTTP) | 3 | 3 | **Undetected** | `Backdoor:Win64/AdaptixC2.MKA!MTB` | none | Broke three successive static code signatures by reordering API resolution, reordering struct-field updates after `vsnprintf`, and replacing `+= 0x20` with `|= 0x20` in two Djb2 hash loops. |
| **Havoc** (Demon x64) | 3 | 3 | **Undetected** | `Backdoor:Win64/Havoc.AJ!MTB` | none | Broke three static signatures targeting compiled AES code and key-generation code: replaced arithmetic `xtime` with a lookup table, flattened `AddRoundKey`, and hoisted AES key/IV pointers out of the key-generation loops. |
| **Sliver** (Windows beacon) | 8 | 8 | **Undetected** | `Trojan:Win32/Gracing.I` | none | Disabled Garble symbol obfuscation (restoring the standard Go pclntab magic), then removed successive Defender string signatures by renaming Go protobuf types/getters and finally XOR-obfuscating the embedded protobuf descriptor and renaming the `sliverpb` Go package. |
| **Metasploit** (Meterpreter reverse HTTP x64) | 17 | 5 accepted, 11 rejected, 1 stop | **Still detected — plateau** | `HackTool:Win64/Meterpreter.A!dll` | `Trojan:Win32/Tecabans.A!cl` | Cleared all named Meterpreter/ReflectiveLoader signatures with XOR + emulator-aware code re-encoding, ReflectiveLoader scrubbing, and a polymorphic loader. Then hit a generic cloud-ML detection (`Tecabans.A!cl`); host template, payload transform, section name, overlay, size padding, resource packaging, staged delivery and direct `metsrv` EXE variants all failed or were rejected. |
| **Mythic — Xenon** | 1 (baseline) | 0 | **Already undetected** | none | none | Default x64 HTTP beacon produced no Defender alerts and checked in successfully. No source changes made. |
| **Mythic — Nomad-X** | 1 (baseline) | 0 | **Already undetected** | none | none | Default beacon produced no Defender alerts and checked in successfully. No source changes made. |

**Totals:** 33 experiments across six C2 frameworks. Five of the six targets ended with a fully undetected, functional beacon (AdaptixC2, Havoc and Sliver through bypasses; Mythic Xenon and Nomad-X because their baselines were clean). Metasploit was reduced from named Meterpreter signatures to a generic cloud-ML verdict, but the embedded Meterpreter stage itself could not be hidden without breaking staged/stageless compatibility with the fixed handler.

## Detection Layers Seen

The experiments hit three different kinds of Defender detection. This is useful when reading the individual reports:

1. **Static file signatures (YARA / PEHSTR_EXT).** Defender matches exact byte or instruction sequences in the file when it is written to disk. These are the most specific detections and were solved by changing the compiled code or embedded strings while keeping behavior identical.
2. **Emulation / unpacking signatures.** Defender can emulate a small decryptor stub, unpack the payload in memory, and then match the same static signatures against the reconstructed image. This defeated simple XOR and required scrubbing/re-encoding the actual signature-bearing loader code.
3. **Cloud / machine-learning classification (`!cl`, `!ml`, `!MTB`).** No fixed byte pattern is available. Defender scores the whole file — section layout, imports, entropy, entropy of embedded images, packer-like stubs, host-template metadata — and assigns a generic Trojan or HackTool label. This is what stopped the Metasploit run.

A recurring lesson is that **accepted does not equal undetected**: breaking one signature often revealed the next one hidden behind it. That is why AdaptixC2, Havoc and Sliver each required several iterations before reaching zero alerts.

## Individual Reports

- [`adaptixc2-beaconhttp-defender.md`](adaptixc2-beaconhttp-defender.md) — 3 iterations, undetected.
- [`havoc-defender.md`](havoc-defender.md) — 3 iterations, undetected.
- [`sliver-defender.md`](sliver-defender.md) — 8 iterations, undetected.
- [`metasploit-defender.md`](metasploit-defender.md) — 17 iterations, plateaued at cloud-ML detection.
- [`mythic-xenon-defender.md`](mythic-xenon-defender.md) — baseline clean, no changes.
- [`mythic-nomadx-defender.md`](mythic-nomadx-defender.md) — baseline clean, no changes.

## How the Runs Went

### AdaptixC2 — three clean reorderings

Defender first flagged the beacon as `Backdoor:Win64/AdaptixC2.MKA!MTB` using a weighted static signature made of two code fragments: API resolution order for `HeapReAlloc`/`HeapFree` and an RC4 loop. Swapping two independent API-resolution lines removed one fragment and dropped the score below the threshold. Defender immediately answered with a new variant (`MKB!MTB`) built around a single 72-byte instruction sequence in the beacon's formatted-output function; swapping two independent pointer updates broke it. The third alert, `VirTool:Win64/Adeptesz.A`, matched a hash-loop instruction (`addl`); changing `c += 0x20` to `c |= 0x20` preserved the hash result but compiled to a different instruction (`orl`). The beacon then produced no alerts and still checked in.

### Havoc — AES code fingerprints

The Demon beacon was detected at write time as `Backdoor:Win64/Havoc.AJ!MTB` based on compiled AES routines. Replacing the arithmetic AES `xtime` function with a precomputed lookup table removed the first code pattern. The next alert, `Havoc.KK!MTB`, matched the AES `AddRoundKey` loop and a default `notepad.exe` path string; flattening `AddRoundKey` into one loop broke that pattern. The third alert, `Havoc.MK!MTB`, matched a key-generation loop that reloaded a pointer through a global structure on every iteration; hoisting the pointer into a local variable changed the generated loop and cleared the final alert.

### Sliver — symbol and descriptor cleanup

Sliver's first detection was special: Defender's Go-specific check saw a non-standard Go `pclntab` magic created by Garble obfuscation. Building without Garble restored the standard magic and moved the verdict to a series of `SuspGolang` string signatures. Those signatures were built from plaintext Go type and method names retained in the symbol table (`WindowsPrivilegeEntry`, `ChmodReq`, `PollIntervalReq`, `InvokeInProcExecuteAssemblyReq`, `PollInterval` and the `GetMAC` getter). Renaming each type while preserving the protobuf wire format removed one signature after another. The last alert, `VirTool:Win32/Sliver.A!MTB`, matched plaintext `sliverpb` identifiers across both the Go symbols and the embedded protobuf descriptor; XOR-encoding the raw descriptor at rest and giving the Go package a long innocuous name removed the remaining strings, leaving the beacon undetected.

### Metasploit — named signatures, then a cloud-ML wall

Meterpreter started with `HackTool:Win64/Meterpreter.A!dll` matching the embedded `metsrv.x64.dll`. XOR-encrypting the whole embedded DLL removed the on-disk bytes, but Defender emulated the decryptor stub and matched the unpacked DLL in memory. Re-encoding several instructions inside the matched loader blobs broke that; Defender then matched the original ReflectiveLoader export and hash constants, so the embedded loader was zeroed and replaced with an external polymorphic loader. That cleared the named Meterpreter signatures.

From that point on, Defender fell back to generic machine-learning verdicts: first `Trojan:Win32/Mikey.SE!MTB`, then `Sabsik.FL.A!ml`, then `Tecabans.A!cl`. Removing XOR, changing section permissions to RX, replacing the minimal shellcode-loader host with a conventional compiled application, encoding the payload at rest, renaming the `.payload` section, moving the stage to a file overlay, changing the host subsystem/metadata, padding the file past 20 MB, and finally emitting the scrubbed `metsrv` image directly as the EXE all either changed the alert name or produced the same `Tecabans.A!cl` verdict. Staged delivery removed the embedded stage but could not connect to the fixed external stageless handler. The analyst stopped after iteration 17: the only invariant left was the Meterpreter image itself, and no concrete signature or untested structural lever remained.

### Mythic (Xenon and Nomad-X) — clean baselines

Both Mythic beacons were detonated once with the same Oracle and callback check. Neither triggered any Defender alert, and both called back successfully. The loop therefore ended immediately without changing any code. These two rows are useful baselines: a beacon can be clean in this lab configuration even when older signatures target the same framework.

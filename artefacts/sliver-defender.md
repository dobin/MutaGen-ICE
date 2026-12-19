# Sliver Windows Beacon — Defender Evasion Report

**C2 framework:** Sliver (Windows x64 beacon, Go)
**Target:** Microsoft Defender Antivirus / MDE on Windows 11 (DetonatorAgent oracle)
**Lab period:** 18 December 2026, Defender signature 1.467.x
**Result:** ✅ **Undetected after 8 iterations** (no Defender alert, beacon callback confirmed)

## Summary

Sliver's default Windows beacon was caught at file-write time by a chain of eight different Defender detections. Unlike the C-based beacons, all of these detections were driven by **Go metadata that survives in every Go binary**: the `pclntab` magic value, function and method names, and the embedded protobuf descriptor. Defender did not need to run the beacon.

The first fix was to stop using Garble symbol obfuscation so the binary carried the normal Go `pclntab` magic. That exposed a sequence of string signatures built from Go type and method names in the symbol table. Iterations 2–7 renamed individual protobuf types and one getter while preserving the protobuf wire format. The final alert matched plaintext `sliverpb` identifiers across both the Go symbols and the embedded descriptor, so the descriptor was XOR-encoded at rest and the Go package was renamed.

After iteration 8 the beacon produced **zero alerts**, and the functionality check confirmed a working Sliver callback.

## Iterations

| Iter | Defender detection string | Detection trigger summary | Analysis (short) | Hypothesis (short) |
| --- | --- | --- | --- | --- |
| 1 | `Trojan:Win32/Gracing.I` | Go-aware static check at write time (unknown `pclntab` magic) | Garble symbol obfuscation replaces the Go `pclntab` magic with a per-build random value. Defender marks the file as having unknown Go magic (`RPF:GoLang:pclntab_magic_unknown`) and, for files dropped under a user path like `C:\Users\...`, flags it via the Gracing.I finalizer. | Build the beacon without Garble (standard Go build) so the standard Go 1.27 `pclntab` magic returns. That should clear the unknown-magic attribute and the Gracing.I detection. |
| 2 | `Trojan:Win32/SuspGolang.AM` | Static string signature at write time (8 of 8 weight-1 Go symbol strings) | Standard Go builds keep full function/method names in `pclntab` even with `-s -w`. The rule requires eight fragments, including `WindowsPrivilegeEntry).` and other Go method names; the beacon contains all eight. | Rename the Go type `WindowsPrivilegeEntry` and all its method symbols to `WinPrivilegeRecord` (and update references), removing the targeted substring while keeping the protobuf wire schema unchanged. |
| 3 | `Trojan:Win32/SuspGolang.LK` | Static string signature at write time (8 of 8 Go method-symbol strings) | The rule requires eight Go method fragments including `ChmodReq).`, `RportFwdReq).`, `RportFwdListener).` and related protobuf receiver names. All are present as generated methods. | Rename the Go struct `ChmodReq` to `ModeChangeRequest` and all its method receivers, add a type alias so callers still compile, and leave the `.proto` and raw descriptor untouched. |
| 4 | `Trojan:Win32/SuspGolang.LY` | Static string signature at write time (10 of 10 weight-1 strings) | Requires ten strings, including `PollIntervalReq).` and `ReconfigureReq).` from protobuf receivers, plus standard Go method names like `).SetDeadline`. All ten are present. | Rename `PollIntervalReq` to `PollingIntervalConfig` (all receivers/literals) with a compatibility alias; remove the `PollIntervalReq).` symbol without changing wire format. |
| 5 | `Trojan:Win32/SuspGolang.NK` | Static string signature at write time (10 of 10 weight-1 strings) | Requires ten strings, including `InvokeInProcExecuteAssemblyReq).` plus Go standard-library method names (`).TryLock`, `).Nanoseconds`, etc.). The beacon contains all ten. | Rename `InvokeInProcExecuteAssemblyReq` to `InProcExecAssemblyRequest` (methods and references) with an alias so callers compile; keep the raw descriptor and wire message name unchanged. |
| 6 | `Trojan:Win32/SuspGolang.Y` | Static string signature at write time (10 of 11 weight-1 strings) | The rule needs 10 of 11 strings, including `PollInterval).` and `ProcessDumpReq).`. Generated methods on `sliverpb.PollInterval` create the `PollInterval).` substring in `pclntab`. | Rename `PollInterval` to `PollIntervalAck` with a type alias; remove the `PollInterval).` symbol while preserving wire format and field tags. |
| 7 | `Trojan:Win64/Sliver.K!AMTB` | Static string signature at write time (all 3 literal strings) | The rule requires `.GetActiveC2`, `.GetMAC` and `.GetHostname`. The `.GetMAC` string comes from the generated getter `(*NetInterface).GetMAC`. | Rename the getter to `HardwareAddress` (same implementation returning `x.MAC`). The `.GetMAC` substring disappears, dropping the score to 2/3. Wire format unchanged. |
| 8 | `VirTool:Win32/Sliver.A!MTB` | Static string signature at write time (multiple PEHSTR rules over plaintext `sliverpb` identifiers) | The rules match plaintext `sliverpb` protobuf artifacts: message/enum names in the embedded raw descriptor (one rule alone gets five matches), `*sliverpb.<Type>` Go runtime names, and getter symbols with short gaps between them. The previous individual renames cannot remove these while the raw descriptor and package name remain plaintext. | XOR-encode the embedded `file_sliverpb_sliver_proto_rawDesc` string (decode at init before use) and rename the Go package `sliverpb` to a long non-matching name, adding explicit import aliases so existing code still uses `sliverpb`. |

All eight candidates passed the functionality check: each beacon executed and established a Sliver session callback.

## Walkthrough

### Chapter 1 — Iteration 1: Fixing the Garble-obfuscated `pclntab` magic

**What Defender saw.** The beacon was flagged at write time as `Trojan:Win32/Gracing.I`. This rule is run after Go-specific parsing: when Defender sees a file with the attribute `RPF:GoLang:pclntab_magic_unknown` in a user-visible path (for example under `C:\Users\...`), it flags the file unless the `pclntab` magic is one of the four known Go values (`0xFFFFFFF0`, `0xFFFFFFF1`, `0xFFFFFFFA`, `0xFFFFFFFB`).

**Why it fired.** Sliver builds Windows beacons with Garble symbol obfuscation enabled by default. Garble intentionally randomizes the Go `pclntab` magic per build. That made Defender mark the file as an unknown Go binary and immediately apply the Gracing.I verdict.

**What was done.** In `server/generate/binaries.go`, the beacon build path was forced to the non-obfuscated standard Go build (`goConfig.Obfuscation = false`), and `-s -w` was applied explicitly so the stripping that Garble previously provided was not lost. The standard Go 1.27 magic is now present.

**Outcome.** Accepted. `Gracing.I` disappeared, but the now-standard Go binary carried full symbol names, so Defender raised `Trojan:Win32/SuspGolang.AM`. Beacon callback confirmed.

### Chapter 2 — Iteration 2: Renaming `WindowsPrivilegeEntry`

**What Defender saw.** `Trojan:Win32/SuspGolang.AM` is a string rule that needs eight of eight weight-1 substrings. They are Go `pclntab` method-symbol fragments such as `WindowsPrivilegeEntry).`, `GetPrivsReq).`, `PivotStartListenerReq).` and `.XORKeyStream`.

**Why it fired.** Even with `-s -w`, Go keeps type and method names in `pclntab` for reflection and stack traces. The generated protobuf type `WindowsPrivilegeEntry` contributes all its method receiver symbols (`(*WindowsPrivilegeEntry).Reset`, `.String`, etc.), each containing the substring `WindowsPrivilegeEntry).`. Together with seven other present strings, the score reached 8/8.

**What was done.** The Go type was renamed from `WindowsPrivilegeEntry` to `WinPrivilegeRecord` in `protobuf/sliverpb/sliver.pb.go`, including all receiver methods, field/getter types, `goTypes` entries, and references in `implant/sliver/handlers/handlers_windows.go`. The protobuf raw descriptor and `.proto` message name were left untouched, so the wire format did not change.

**Outcome.** Accepted; verdict changed to `Trojan:Win32/SuspGolang.LK`. Beacon callback confirmed.

### Chapter 3 — Iteration 3: Renaming `ChmodReq`

**What Defender saw.** `Trojan:Win32/SuspGolang.LK` requires eight of eight weight-1 strings, all Go `pclntab` method receiver fragments ending in `).`: `ChmodReq).`, `RportFwdStopListenerReq).`, `RportFwdStartListenerReq).`, `RportFwdListener).`, `RportFwdListeners).`, `RportFwdListenersReq).`, `RPortfwd).` and `RportFwdReq).`.

**Why it fired.** Generated protobuf methods on these message types create those receiver names in the symbol table. Seven of the fragments come from Sliver's port-forwarding messages, and the eighth comes from `ChmodReq`.

**What was done.** Only the Go type `ChmodReq` was renamed to `ModeChangeRequest`, along with all its method receivers and composite literals, and the `goTypes` entry was updated. A type alias `type ChmodReq = ModeChangeRequest` keeps all existing callers compiling. `sliver.proto`, the raw descriptor bytes, gRPC service names and wire format were untouched.

**Outcome.** Accepted; verdict changed to `Trojan:Win32/SuspGolang.LY`. Beacon callback confirmed.

### Chapter 4 — Iteration 4: Renaming `PollIntervalReq`

**What Defender saw.** `Trojan:Win32/SuspGolang.LY` needs ten of ten weight-1 strings. Six are Go protobuf method symbols (`WGSocksServer).`, `WGSocksServers).`, `WGTCPForwarders).`, `ReconfigureReq).`, `Reconfigure).`, `PollIntervalReq).`); the other four are standard-library net method fragments (`).LocalAddr`, `).RemoteAddr`, `).SetDeadline`, `).SetReadDeadline`).

**Why it fired.** The standard non-garbled build keeps all of those method names. `PollIntervalReq` was still defined under its original name, so all ten strings matched, reaching the threshold of 10.

**What was done.** The Go struct `PollIntervalReq` was renamed to `PollingIntervalConfig`, with all receivers and literals updated and a type alias `type PollIntervalReq = PollingIntervalConfig` added. The protobuf schema, descriptor bytes and service names were left unchanged.

**Outcome.** Accepted; verdict changed to `Trojan:Win32/SuspGolang.NK`. Beacon callback confirmed.

### Chapter 5 — Iteration 5: Renaming `InvokeInProcExecuteAssemblyReq`

**What Defender saw.** `Trojan:Win32/SuspGolang.NK` requires ten of ten strings. One is `InvokeInProcExecuteAssemblyReq).`; the other nine are Go standard-library and helper-package method fragments (`).AffirmLogin`, `).LoadOrStore`, `).GetUserProfileDirectory`, `).LoadAndDelete`, `).CompareAndDelete`, `).TryLock`, `).Nanoseconds`, `).GetTokenPrimaryGroup`, `).GetTokenUser`).

**Why it fired.** The `sliverpb.InvokeInProcExecuteAssemblyReq` type still generated method symbols containing its name. Together with the other nine strings still present in the Go binary, the rule reached 10/10.

**What was done.** The defined type was renamed to `InProcExecAssemblyRequest` in `sliver.pb.go`, with all receivers, constructors and references updated and the `goTypes` entry changed. A type alias preserves compatibility for callers. The raw descriptor and wire message name were left unchanged.

**Outcome.** Accepted; verdict changed to `Trojan:Win32/SuspGolang.Y`. Beacon callback confirmed.

### Chapter 6 — Iteration 6: Renaming `PollInterval`

**What Defender saw.** `Trojan:Win32/SuspGolang.Y` requires 10 of 11 weight-1 strings, for example `PollInterval).` and `ProcessDumpReq).`, produced by generated protobuf methods and vendored gokrb5 methods.

**Why it fired.** The type `sliverpb.PollInterval` still existed with generated methods (`Reset`, `String`, `ProtoMessage`, etc.), so `pclntab` contained receiver symbols like `(*PollInterval).Reset`, embedding `PollInterval).`. Nine other targeted strings were also present, giving the required score of 10.

**What was done.** The Go type was renamed to `PollIntervalAck` with all its methods/literals, and `type PollInterval = PollIntervalAck` was added for compatibility. The `.proto`, descriptor bytes, tags and wire names were untouched.

**Outcome.** Accepted; verdict changed from `SuspGolang.Y` to `Trojan:Win64/Sliver.K!AMTB`. Beacon callback confirmed.

### Chapter 7 — Iteration 7: Renaming the `GetMAC` getter

**What Defender saw.** `Trojan:Win64/Sliver.K!AMTB` has a very small rule: it fires when all three literal strings `.GetActiveC2`, `.GetMAC` and `.GetHostname` are present in the file.

**Why it fired.** The first and third strings come from Sliver's `Register` getters. The middle string `.GetMAC` came from a single generated getter, `func (x *NetInterface) GetMAC() string`.

**What was done.** That method was renamed to `HardwareAddress` (same implementation, returning `x.MAC`). No callers existed in the repository. The protobuf field, raw descriptor and wire encoding were unchanged.

**Outcome.** Accepted; verdict changed to `VirTool:Win32/Sliver.A!MTB`. Beacon callback confirmed.

### Chapter 8 — Iteration 8: Hiding the `sliverpb` descriptor and package name

**What Defender saw.** The final baseline was `VirTool:Win32/Sliver.A!MTB`, which consists of several static PEHSTR rules over plaintext Sliver protobuf identifiers:

- rule `_2` needs at least 4 of 6 `sliverpb` message/enum names;
- rule `_3` needs at least 6 of 9 `*sliverpb.<Type>` Go pointer-type strings;
- rule `_0` needs all 6 `sliverpb` Go/protobuf identifiers;
- rule `_4` needs 9 sequences of adjacent generated getter symbols separated by no more than 30 bytes, with `sliverpb` appearing in the gaps.

**Why it fired.** Seven iterations of renaming individual types could not remove these strings because two large sources remained plaintext:

1. The embedded `file_sliverpb_sliver_proto_rawDesc` constant contained the entire protobuf descriptor, including `.sliverpb.<MessageName>` strings (five matches for rule `_2` by itself).
2. The Go package was still named `sliverpb`, so runtime type names such as `*sliverpb.SomeType` and package-qualified method symbols filled the `pclntab` gaps and matched the other rules.

**What was done.** Two coordinated changes were made while preserving all earlier renames:

1. The raw descriptor string literal in `sliver.pb.go` was replaced with an XOR-encoded (key `0x5A`) string and a small decoder run before package init, so the runtime descriptor bytes passed to protobuf are identical but no plaintext `.sliverpb.*` strings exist on disk.
2. The Go package clause in `protobuf/sliverpb/` was renamed from `sliverpb` to `protobufmessageslongnameextended`. Every importer (245 files) received an explicit `sliverpb` import alias so existing code compiled unchanged. This removed `*sliverpb.*` type names and lengthened the gaps between adjacent getter symbols beyond the 30-byte rule window.

**Outcome.** Accepted — **no alerts**. The resulting beacon was undetected at write and during detonation, and the functionality check confirmed a working Sliver callback. Best commit: `873b1bf`.

## Takeaways for Defenders and Red Teamers

- Go binaries expose a lot of metadata even after `-s -w`: `pclntab` magic, type and method names, and embedded protobuf descriptors. Defender's Go-specific signatures exploited each of these in turn.
- Simple renaming only shifts the problem: as long as the raw descriptor and package name remain plaintext, rules keyed on the framework name still match. The final iteration combined encoding the descriptor at rest with a package rename.
- The oracle's callback test matters here: all these changes preserved protobuf wire compatibility and C2 functionality, confirming the evasion did not simply break the beacon.
- For blue teams, these detections are static and easy for an attacker to iterate against. Runtime behavior (beacon traffic shape, child processes, memory) remains the more durable layer.

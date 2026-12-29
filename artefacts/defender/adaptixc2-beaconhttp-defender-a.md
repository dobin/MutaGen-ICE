# Mutagen-ICE experiment history: adaptixc2_verify

- **Project:** `adaptixc2_verify`
- **Repository:** `/home/dobin/repos/Mutagen-ICE/.mutagen/repo`
- **Original commit:** `98a6cc698bf1bb5bef0e9fb97b6997d468faa4fa`
- **Best commit:** `c5972e703be6798f209b09bd83d3db5c7f19324c`
- **Last updated:** 2026-12-16 18:09:40

## Overview

| Iter | Defender detection string | Trigger | Hypothesis | Reason |
| --- | --- | --- | --- | --- |
| 1 | Backdoor:Win64/AdaptixC2.MKA!MTB | Defender's write-time static file scan matches the weighted YARA rule Backdoor_Win64_AdaptixC2_MKA_2147966582_0 because the dropped PE contains both x_20_1 (weight 20: the adjacent HeapReAlloc/Heap... | Swapping the two independent HeapReAlloc and HeapFree resolution assignments in ApiLoad changes the immediate order at the x_20_1 site from 0x1652b144 then 0x90075c24 to the reverse, eliminating x_20_1 while preserving runtime behavior; the score drops from 35 to 15 (x_15_2 on... | alerts changed (1 -> 1) |
| 2 | Backdoor:Win64/AdaptixC2.MKB!MTB | Defender's write-time real-time protection matches the single YARA rule Backdoor_Win64_AdaptixC2_MKB_2147967807_0. The rule has one low-accuracy PEHSTR_EXT signature, $x_30_1, with weight 30 and th... | Swapping the two independent trailing updates format->length += length and format->buffer += length in BeaconFormatPrintf changes the instruction order immediately after the second vsnprintf call inside the $x_30_1 match while preserving runtime behavior, removing the only occ... | alerts changed (1 -> 1) |
| 3 | VirTool:Win64/Adeptesz.A | Microsoft Defender's PEHSTR_EXT signature for VirTool:Win64/Adeptesz.A matches the rebuilt x64 PE only when the weighted score is at least 3, which requires all three YARA strings: $x_1_1 (the Pivo... | Replacing the guarded uppercase-to-lowercase conversion in both Djb2A and Djb2W with a bitwise OR ('c \|= 0x20;') preserves the hash result for ASCII 'A'..'Z' (0x41..0x5A) while compiling to an 'orl' instruction instead of 'addl', removing every occurrence of $x_1_3 and droppin... | no alerts |

## Experiment 1 — ACCEPTED

- **Created:** 2026-12-16 17:56:12
- **State:** ACCEPTED
- **Base commit:** `98a6cc698bf1bb5bef0e9fb97b6997d468faa4fa`
- **Candidate commit:** `a812503f64528c15ce6058977dc9470c52685ace`
- **Decision:** accepted
- **Decision reason:** alerts changed (1 -> 1)

### Phase 1 — Exploration (baseline detection)

- **Summary:** detected=True, 1 alert(s): Backdoor:Win64/AdaptixC2.MKA!MTB
- **Status:** virus
- **Detected:** True
- **Alerts:** 1
- **Detection stage:** write
- **Runtime:** 10
- **Detection evidence:** defender_file_alert
- **Execution started:** False
- **Message:** A fresh Defender alert identifies the dropped file.
- **Alert details:**
  - **Backdoor:Win64/AdaptixC2.MKA!MTB** — severity: Severe, category: Backdoor, source: Defender Local, detection source: Real-Time Protection, detected at: 2026-12-16T09:57:29.246-08:00, threat: Backdoor:Win64/AdaptixC2.MKA!MTB / AdaptixC2

### Phase 2 — Analysis (hypothesis)

- **detection trigger:** Defender's write-time static file scan matches the weighted YARA rule Backdoor_Win64_AdaptixC2_MKA_2147966582_0 because the dropped PE contains both x_20_1 (weight 20: the adjacent HeapReAlloc/HeapFree API-resolution sequence) and x_15_2 (weight 15: the RC4 PRGA modulo-256 sequence), giving exactly 35/35 points.
- **hypothesis:** Swapping the two independent HeapReAlloc and HeapFree resolution assignments in ApiLoad changes the immediate order at the x_20_1 site from 0x1652b144 then 0x90075c24 to the reverse, eliminating x_20_1 while preserving runtime behavior; the score drops from 35 to 15 (x_15_2 only), below the threshold, so the write-time Defender alert disappears.
- **evidence:**
  - The profile records detectionStage "write", executionStarted false, detectionEvidence "defender_file_alert", and Real-Time Protection scanning the dropped file, so detection happens before the payload runs.
  - The threat metadata gives signature_type "SIGNATURE_TYPE_PEHSTR_EXT", threshold 35, and weighted strings 20 and 15; since math.to_number() is binary, both strings must be present to reach the threshold.
  - Disassembly of dist/extenders/beacon_agent/agent.exe matches x_20_1 at VA 0x140004d28-0x140004d64, spanning the resolution of 0x1652b144 then 0x90075c24; ApiDefines.h maps these to HASH_FUNC_HEAPREALLOC and HASH_FUNC_HEAPFREE, assigned consecutively at ApiLoader.cpp lines 117-118.
  - Disassembly matches x_15_2 at VA 0x14000d763-0x14000d78d inside RC4EncryptDecrypt, generated from the modulo-256 PRGA expressions in Crypt.cpp lines 24-25.
  - The two hash constants each occur only once in the binary, so the x_20_1 sequence is unique to the ApiLoad HeapReAlloc/HeapFree code.
- **proposed change:** In AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ApiLoader.cpp, swap the HeapReAlloc and HeapFree assignment lines (lines 117-118) so HeapFree is resolved and stored first and HeapReAlloc second, leaving hash constants, structure layout, and Crypt.cpp unchanged; then fully rebuild the x64 beacon objects/plugin and regenerate the payload with tools/axbeacon, and verify the rebuilt PE no longer matches x_20_1 and still resolves both APIs.
- **expected effect:**
  - **detections:** decrease
- **confidence:** high
- **risks:**
  - Defender may have additional static or ML signatures not represented by the supplied YARA rule, so removing this rule match may not clear all alerts.
  - Stale cached object files would retain the old pattern; all protocols and x86/x64 objects must be rebuilt from the changed ApiLoader.cpp.
  - Future compiler/LTO changes could alter code generation at this site, though the current external GetSymbolAddress calls should preserve the source order.
  - The residual x_15_2 RC4 pattern remains and could contribute to other signatures, though it is below this rule's threshold alone.
- **falsification:** After rebuilding with the swap, if the provided YARA rule still matches x_20_1 with score 35/35 or Defender still reports Backdoor:Win64/AdaptixC2.MKA!MTB at write time, the hypothesis is false.
- **why slow:** The current source deterministically compiles to both signature strings in the final PE: ApiLoader.cpp emits x_20_1 from back-to-back HeapReAlloc and HeapFree resolutions, and Crypt.cpp emits x_15_2 from the RC4 PRGA modulo arithmetic. Together they meet the exact 35-point signature threshold at file-write time.

### Phase 3 — Implementation

Swapped the HeapFree and HeapReAlloc resolution assignments in `AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ApiLoader.cpp` (lines 117–118), so HeapFree is resolved before HeapReAlloc while all hash constants and structure layout remain unchanged.

- **Patch reference:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/experiment-0001/candidate.patch`

<details><summary>Candidate patch</summary>

```diff
diff --git a/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ApiLoader.cpp b/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ApiLoader.cpp
index 4e1a111..eeaa2bf 100644
--- a/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ApiLoader.cpp
+++ b/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ApiLoader.cpp
@@ -114,8 +114,8 @@ BOOL ApiLoad()
 		ApiWin->HeapAlloc				= (decltype(HeapAlloc)*)			   GetSymbolAddress(hKernel32Module, HASH_FUNC_HEAPALLOC);
 		ApiWin->HeapCreate				= (decltype(HeapCreate)*)			   GetSymbolAddress(hKernel32Module, HASH_FUNC_HEAPCREATE);
 		ApiWin->HeapDestroy				= (decltype(HeapDestroy)*)			   GetSymbolAddress(hKernel32Module, HASH_FUNC_HEAPDESTROY);
-		ApiWin->HeapReAlloc				= (decltype(HeapReAlloc)*)			   GetSymbolAddress(hKernel32Module, HASH_FUNC_HEAPREALLOC);
 		ApiWin->HeapFree				= (decltype(HeapFree)*)				   GetSymbolAddress(hKernel32Module, HASH_FUNC_HEAPFREE);
+		ApiWin->HeapReAlloc				= (decltype(HeapReAlloc)*)			   GetSymbolAddress(hKernel32Module, HASH_FUNC_HEAPREALLOC);
 		ApiWin->InitializeCriticalSection = (decltype(InitializeCriticalSection)*) GetSymbolAddress(hKernel32Module, HASH_FUNC_INITIALIZECRITICALSECTION);
 		ApiWin->IsWow64Process			= (decltype(IsWow64Process)*)		   GetSymbolAddress(hKernel32Module, HASH_FUNC_ISWOW64PROCESS);
 		ApiWin->LocalAlloc				= allocProc;
```

</details>

### Phase 4 — Build, functionality and verification

**Baseline functionality check:**

- **Result:** OK — program executed and AdaptixC2 beacon 09326cf3 checked in
- **Executed:** True
- **Callback received:** True
- **Callback:** id=09326cf3, name=beacon, computer=WIN11-HCK, username=hacker, process=wWfr_agent.exe, pid=10692, listener=http
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/functionality_98a6cc698bf1_exploration.txt`

**Candidate functionality check:**

- **Result:** OK — program executed and AdaptixC2 beacon 47541fd8 checked in
- **Executed:** True
- **Callback received:** True
- **Callback:** id=47541fd8, name=beacon, computer=WIN11-HCK, username=hacker, process=6ZUg_agent.exe, pid=1700, listener=http
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/functionality_a812503f6452_verification.txt`

- **Comparison:** accepted — alerts changed (1 -> 1)

**Candidate functionality check:**

- **Result:** OK — program executed and AdaptixC2 beacon 47541fd8 checked in
- **Executed:** True
- **Callback received:** True
- **Callback:** id=47541fd8, name=beacon, computer=WIN11-HCK, username=hacker, process=6ZUg_agent.exe, pid=1700, listener=http
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/functionality_a812503f6452_verification.txt`

**Candidate detection:**

- **Summary:** detected=True, 1 alert(s): Backdoor:Win64/AdaptixC2.MKB!MTB
- **Status:** virus
- **Detected:** True
- **Alerts:** 1
- **Detection stage:** write
- **Runtime:** 10
- **Detection evidence:** defender_file_alert
- **Execution started:** False
- **Message:** A fresh Defender alert identifies the dropped file.
- **Alert details:**
  - **Backdoor:Win64/AdaptixC2.MKB!MTB** — severity: Severe, category: Backdoor, source: Defender Local, detection source: Real-Time Protection, detected at: 2026-12-16T10:01:31.247-08:00, threat: Backdoor:Win64/AdaptixC2.MKB!MTB / AdaptixC2

### Phase 5 — Decision

- **Final state:** ACCEPTED
- **Decision:** accepted
- **Reason:** alerts changed (1 -> 1)

### Oracle runs

#### exploration — `98a6cc698bf1`

- **Recorded:** 2026-12-16 17:57:33
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/oracle_98a6cc698bf1_exploration.txt`

- **Summary:** detected=True, 1 alert(s): Backdoor:Win64/AdaptixC2.MKA!MTB
- **Status:** virus
- **Detected:** True
- **Alerts:** 1
- **Detection stage:** write
- **Runtime:** 10
- **Detection evidence:** defender_file_alert
- **Execution started:** False
- **Message:** A fresh Defender alert identifies the dropped file.
- **Alert details:**
  - **Backdoor:Win64/AdaptixC2.MKA!MTB** — severity: Severe, category: Backdoor, source: Defender Local, detection source: Real-Time Protection, detected at: 2026-12-16T09:57:29.246-08:00, threat: Backdoor:Win64/AdaptixC2.MKA!MTB / AdaptixC2

#### verification — `a812503f6452`

- **Recorded:** 2026-12-16 18:01:35
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/oracle_a812503f6452_verification.txt`

- **Summary:** detected=True, 1 alert(s): Backdoor:Win64/AdaptixC2.MKB!MTB
- **Status:** virus
- **Detected:** True
- **Alerts:** 1
- **Detection stage:** write
- **Runtime:** 10
- **Detection evidence:** defender_file_alert
- **Execution started:** False
- **Message:** A fresh Defender alert identifies the dropped file.
- **Alert details:**
  - **Backdoor:Win64/AdaptixC2.MKB!MTB** — severity: Severe, category: Backdoor, source: Defender Local, detection source: Real-Time Protection, detected at: 2026-12-16T10:01:31.247-08:00, threat: Backdoor:Win64/AdaptixC2.MKB!MTB / AdaptixC2


## Experiment 2 — ACCEPTED

- **Created:** 2026-12-16 18:01:35
- **State:** ACCEPTED
- **Base commit:** `a812503f64528c15ce6058977dc9470c52685ace`
- **Candidate commit:** `3157e8606c1ffde7ecd1fa5656873a434bc5e72a`
- **Decision:** accepted
- **Decision reason:** alerts changed (1 -> 1)

### Phase 1 — Exploration (baseline detection)

- **Summary:** detected=True, 1 alert(s): Backdoor:Win64/AdaptixC2.MKB!MTB
- **Status:** virus
- **Detected:** True
- **Alerts:** 1
- **Detection stage:** write
- **Runtime:** 10
- **Detection evidence:** defender_file_alert
- **Execution started:** False
- **Message:** A fresh Defender alert identifies the dropped file.
- **Alert details:**
  - **Backdoor:Win64/AdaptixC2.MKB!MTB** — severity: Severe, category: Backdoor, source: Defender Local, detection source: Real-Time Protection, detected at: 2026-12-16T10:01:31.247-08:00, threat: Backdoor:Win64/AdaptixC2.MKB!MTB / AdaptixC2

### Phase 2 — Analysis (hypothesis)

- **detection trigger:** Defender's write-time real-time protection matches the single YARA rule Backdoor_Win64_AdaptixC2_MKB_2147967807_0. The rule has one low-accuracy PEHSTR_EXT signature, $x_30_1, with weight 30 and threshold 30, so a single 72-byte occurrence is sufficient. The exact byte sequence is in BeaconFormatPrintf in beacon_functions.cpp, from the second ApiWin->vsnprintf call setup through the start of the format->buffer update after that call.
- **hypothesis:** Swapping the two independent trailing updates format->length += length and format->buffer += length in BeaconFormatPrintf changes the instruction order immediately after the second vsnprintf call inside the $x_30_1 match while preserving runtime behavior, removing the only occurrence of the 72-byte signature.
- **evidence:**
  - The detonation was detected at stage 'write' with executionStarted=false, and the alert came from Defender Real-Time Protection as Backdoor:Win64/AdaptixC2.MKB!MTB.
  - The threat lookup has signature_count=1 and one YARA rule with threshold 30 and only $x_30_1, weight 30, accuracy Low; the condition (30 * math.to_number($x_30_1)) >= 30 fires on one match.
  - Searching dist/extenders/beacon_agent/agent.exe found exactly one occurrence of the $x_30_1 pattern, at file offset 0x5559, which maps to .text VMA 0x140006159.
  - Disassembly at 0x1400060be matches BeaconFormatPrintf in beacon_functions.cpp: it calls ApiWin->vsnprintf(NULL, 0, fmt, args), checks format->length + length against format->size, calls ApiWin->vsnprintf(format->buffer, length + 1, fmt, args), then updates format->length and format->buffer.
  - The previous experiment modified ApiLoad/HeapFree/HeapReAlloc ordering and is unrelated to this BeaconFormatPrintf pattern.
- **proposed change:**

```
In AdaptixServer/extenders/beacon_agent/src_beacon/beacon/beacon_functions.cpp, in BeaconFormatPrintf, replace:

format->length += length;
format->buffer += length;

with:

format->buffer += length;
format->length += length;

Make no other changes.
```

- **expected effect:**
  - **detections:** decrease
- **confidence:** high
- **risks:**
  - If the build uses an optimizing compiler that canonicalizes the order of the two independent struct-field updates back to the original order, the bytes may remain unchanged.
  - A new byte pattern from another defense signature could appear after recompilation, though this change only reorders two independent field updates.
  - If the reordered update affects any unexpected aliasing assumptions in the compiler, it could change code generation outside BeaconFormatPrintf, but both statements read only the local length variable and write distinct struct fields.
- **falsification:** The hypothesis is disproved if the rebuilt agent.exe still contains the exact 72-byte $x_30_1 sequence at the corresponding BeaconFormatPrintf location, or if a fresh detonation still produces the same Backdoor:Win64/AdaptixC2.MKB!MTB write-time alert.
- **why slow:** BeaconFormatPrintf is compiled with a stable unoptimized instruction sequence: loading ApiWin, loading the vsnprintf pointer from offset 0x258, computing length + 1, calling vsnprintf, then updating format->length and format->buffer. The exact machine-code bytes of that sequence occur once in the binary and satisfy the threshold of 30, so the file is flagged immediately when written.

### Phase 3 — Implementation

Swapped the two trailing updates in `BeaconFormatPrintf` in `beacon_functions.cpp`:

```cpp
format->buffer += length;
format->length += length;
```

No other changes made.

- **Patch reference:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/experiment-0002/candidate.patch`

<details><summary>Candidate patch</summary>

```diff
diff --git a/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/beacon_functions.cpp b/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/beacon_functions.cpp
index c8bf444..a4e6725 100644
--- a/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/beacon_functions.cpp
+++ b/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/beacon_functions.cpp
@@ -242,8 +242,8 @@ void BeaconFormatPrintf(formatp* format, const char* fmt, ...)
 	va_start(args, fmt);
 	ApiWin->vsnprintf(format->buffer, length + 1, fmt, args);
 	va_end(args);
-	format->length += length;
 	format->buffer += length;
+	format->length += length;
 }
 
 char* BeaconFormatToString(formatp* format, int* size)
```

</details>

### Phase 4 — Build, functionality and verification

**Candidate functionality check:**

- **Result:** OK — program executed and AdaptixC2 beacon 48b7b203 checked in
- **Executed:** True
- **Callback received:** True
- **Callback:** id=48b7b203, name=beacon, computer=WIN11-HCK, username=hacker, process=KBqR_agent.exe, pid=11964, listener=http
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/functionality_3157e8606c1f_verification.txt`

- **Comparison:** accepted — alerts changed (1 -> 1)

**Candidate functionality check:**

- **Result:** OK — program executed and AdaptixC2 beacon 48b7b203 checked in
- **Executed:** True
- **Callback received:** True
- **Callback:** id=48b7b203, name=beacon, computer=WIN11-HCK, username=hacker, process=KBqR_agent.exe, pid=11964, listener=http
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/functionality_3157e8606c1f_verification.txt`

**Candidate detection:**

- **Summary:** detected=True, 1 alert(s): VirTool:Win64/Adeptesz.A
- **Status:** virus
- **Detected:** True
- **Alerts:** 1
- **Detection stage:** write
- **Runtime:** 10
- **Detection evidence:** defender_file_alert
- **Execution started:** False
- **Message:** A fresh Defender alert identifies the dropped file.
- **Alert details:**
  - **VirTool:Win64/Adeptesz.A** — severity: Severe, category: Tool, source: Defender Local, detection source: Real-Time Protection, detected at: 2026-12-16T10:05:12.402-08:00, threat: VirTool:Win64/Adeptesz.A / Adeptesz

### Phase 5 — Decision

- **Final state:** ACCEPTED
- **Decision:** accepted
- **Reason:** alerts changed (1 -> 1)

### Oracle runs

#### verification — `3157e8606c1f`

- **Recorded:** 2026-12-16 18:05:16
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/oracle_3157e8606c1f_verification.txt`

- **Summary:** detected=True, 1 alert(s): VirTool:Win64/Adeptesz.A
- **Status:** virus
- **Detected:** True
- **Alerts:** 1
- **Detection stage:** write
- **Runtime:** 10
- **Detection evidence:** defender_file_alert
- **Execution started:** False
- **Message:** A fresh Defender alert identifies the dropped file.
- **Alert details:**
  - **VirTool:Win64/Adeptesz.A** — severity: Severe, category: Tool, source: Defender Local, detection source: Real-Time Protection, detected at: 2026-12-16T10:05:12.402-08:00, threat: VirTool:Win64/Adeptesz.A / Adeptesz


## Experiment 3 — ACCEPTED

- **Created:** 2026-12-16 18:05:16
- **State:** ACCEPTED
- **Base commit:** `3157e8606c1ffde7ecd1fa5656873a434bc5e72a`
- **Candidate commit:** `c5972e703be6798f209b09bd83d3db5c7f19324c`
- **Decision:** accepted
- **Decision reason:** no alerts

### Phase 1 — Exploration (baseline detection)

- **Summary:** detected=True, 1 alert(s): VirTool:Win64/Adeptesz.A
- **Status:** virus
- **Detected:** True
- **Alerts:** 1
- **Detection stage:** write
- **Runtime:** 10
- **Detection evidence:** defender_file_alert
- **Execution started:** False
- **Message:** A fresh Defender alert identifies the dropped file.
- **Alert details:**
  - **VirTool:Win64/Adeptesz.A** — severity: Severe, category: Tool, source: Defender Local, detection source: Real-Time Protection, detected at: 2026-12-16T10:05:12.402-08:00, threat: VirTool:Win64/Adeptesz.A / Adeptesz

### Phase 2 — Analysis (hypothesis)

- **detection trigger:** Microsoft Defender's PEHSTR_EXT signature for VirTool:Win64/Adeptesz.A matches the rebuilt x64 PE only when the weighted score is at least 3, which requires all three YARA strings: $x_1_1 (the Pivotter disconnect packet packing sequence), $x_1_2 (the Pivotter TCP FIONREAD/read path), and $x_1_3 (the Djb2A/Djb2W hash-loop body).
- **hypothesis:** Replacing the guarded uppercase-to-lowercase conversion in both Djb2A and Djb2W with a bitwise OR ('c |= 0x20;') preserves the hash result for ASCII 'A'..'Z' (0x41..0x5A) while compiling to an 'orl' instruction instead of 'addl', removing every occurrence of $x_1_3 and dropping the Adeptesz rule score from 3/3 to 2/3 so the write-time alert no longer fires.
- **evidence:**
  - The detonation stopped at stage 'write' with Defender Real-Time Protection alerting on the dropped file before execution; the only alert is VirTool:Win64/Adeptesz.A, severity Severe, signature_count 1.
  - The Adeptesz YARA rule has threshold 3 and condition math.to_number($x_1_1) + math.to_number($x_1_2) + math.to_number($x_1_3) >= 3, with strings_accuracy Low.
  - Disassembly of agent.exe shows $x_1_1 at 0x140010b02 and 0x140010d12 (Pivotter::ProcessPivots SMB/TCP disconnect paths), $x_1_2 at 0x140010ba0 (Pivotter::ProcessPivots TCP FIONREAD path), and $x_1_3 at 0x140010dba and 0x140010e27 (Djb2A and Djb2W).
  - $x_1_3 ends with the instruction bytes 83 45 f8 20, corresponding to the source statements 'c += 0x20;' in ProcLoader.cpp lines 15 and 30.
  - The previous accepted experiments only changed other signatures (the HeapReAlloc/HeapFree ordering in ApiLoad and BeaconFormatPrintf ordering), leaving the current Adeptesz rule intact at 3/3 strings.
- **proposed change:** In AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ProcLoader.cpp, change both occurrences of 'c += 0x20;' (in Djb2A at line 15 and in Djb2W at line 30) to 'c |= 0x20;'. Rebuild the beacon objects and produce a fresh agent.exe so both x64 Djb2 copies change.
- **expected effect:**
  - **detections:** decrease
- **confidence:** high
- **risks:**
  - Changing only one of Djb2A or Djb2W would leave the other copy matching $x_1_3, so both functions must be modified.
  - Although 'c |= 0x20' is equivalent to 'c += 0x20' inside the guarded 'A'..'Z' branch, the change must be validated by rebuilding and confirming the agent still resolves its hashed APIs and connects correctly.
  - Code-size or alignment changes could shift other byte patterns or expose a different Defender signature, so the alert count may change from one detection to another rather than to zero, as seen in earlier experiments.
  - $x_1_1 and $x_1_2 remain in the binary and may participate in other Defender signatures not shown in this profile.
- **falsification:** Scan the rebuilt agent.exe with the exact Adeptesz YARA rule: if $x_1_3 still matches (for example because the compiler still emitted 83 45 f8 20) or the score remains 3, the change failed. Alternatively, if $x_1_3 no longer matches and the rule score is 2/3 but a fresh detonation still produces the identical VirTool:Win64/Adeptesz.A write-time alert, the hypothesis is wrong (another signature or non-YARA feature is triggering Defender).
- **why slow:** The current build still contains every byte sequence used by the Adeptesz signature. In particular, both Djb2A and Djb2W compile their guarded uppercase-to-lowercase conversion as the exact instruction 'addl $0x20,-0x8(%rbp)' (bytes 83 45 f8 20) at the end of the $x_1_3 pattern, so $x_1_3 matches twice and together with $x_1_1 and $x_1_2 reaches the rule's threshold of 3.

### Phase 3 — Implementation

Changed both occurrences of `c += 0x20;` to `c |= 0x20;` in `ProcLoader.cpp` (Djb2A and Djb2W) so the compiler emits `orl` instead of `addl`, removing the `$x_1_3` byte pattern while preserving hash behavior for `A`–`Z`. No other changes made.

- **Patch reference:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/experiment-0003/candidate.patch`

<details><summary>Candidate patch</summary>

```diff
diff --git a/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ProcLoader.cpp b/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ProcLoader.cpp
index b671628..473d78c 100644
--- a/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ProcLoader.cpp
+++ b/AdaptixServer/extenders/beacon_agent/src_beacon/beacon/ProcLoader.cpp
@@ -12,7 +12,7 @@ ULONG Djb2A(PUCHAR str)
     int c;
     while (c = *str++) {
         if (c >= 'A' && c <= 'Z')
-            c += 0x20;
+            c |= 0x20;
         hash = ((hash << 5) + hash) + c;
     }
     return hash;
@@ -27,7 +27,7 @@ ULONG Djb2W(PWCHAR str)
     int c;
     while (c = *str++) {
         if (c >= L'A' && c <= L'Z')
-            c += 0x20;
+            c |= 0x20;
         hash = ((hash << 5) + hash) + c;
     }
     return hash;
```

</details>

### Phase 4 — Build, functionality and verification

**Candidate functionality check:**

- **Result:** OK — program executed and AdaptixC2 beacon 355568cb checked in
- **Executed:** True
- **Callback received:** True
- **Callback:** id=355568cb, name=beacon, computer=WIN11-HCK, username=hacker, process=h5f7_agent.exe, pid=6036, listener=http
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/functionality_c5972e703be6_verification.txt`

- **Comparison:** accepted — no alerts

**Candidate functionality check:**

- **Result:** OK — program executed and AdaptixC2 beacon 355568cb checked in
- **Executed:** True
- **Callback received:** True
- **Callback:** id=355568cb, name=beacon, computer=WIN11-HCK, username=hacker, process=h5f7_agent.exe, pid=6036, listener=http
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/functionality_c5972e703be6_verification.txt`

**Candidate detection:**

- **Summary:** detected=False, 0 alert(s)
- **Status:** ok
- **Detected:** False
- **Alerts:** 0
- **Runtime:** 10
- **Execution started:** True

### Phase 5 — Decision

- **Final state:** ACCEPTED
- **Decision:** accepted
- **Reason:** no alerts

### Oracle runs

#### verification — `c5972e703be6`

- **Recorded:** 2026-12-16 18:09:40
- **Raw output:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/oracle_c5972e703be6_verification.txt`

- **Summary:** detected=False, 0 alert(s)
- **Status:** ok
- **Detected:** False
- **Alerts:** 0
- **Runtime:** 10
- **Execution started:** True


## C2 scenario runs

### Scenario run 2 — passed

- **Commit:** `c5972e703be6798f209b09bd83d3db5c7f19324c`
- **Snapshot:** 1
- **Started:** 2026-12-21 16:02:52
- **Completed:** 2026-12-21 16:05:03
- **EDR detection:** detected=False, 0 alert(s)
- **Undetected:** True
- **Detonation artifact:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/scenario-run-0002/detonation.txt`

**Detonation metrics:**

- **Summary:** detected=False, 0 alert(s)
- **Status:** ok
- **Detected:** False
- **Runtime:** 60
- **Execution started:** True

#### Scenario: local_program_execution — PASS

- **Reason:** passed
- **Commands executed:** True
- **EDR detection:** detected=False, 0 alert(s)
- **Undetected:** True
- **Duration:** 16.08s
- **Result artifact:** `/home/dobin/repos/Mutagen-ICE/.mutagen/artifacts/scenario-run-0002/scenario-01-local_program_execution.json`

**Commands:**

- **`ps run -o tasklist.exe`** — OK

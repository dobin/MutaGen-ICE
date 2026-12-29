# Mythic — Nomad-X Beacon — Defender Evasion Report

**C2 framework:** Mythic with the Nomad-X agent (`nomadx.exe`, x64)
**Target:** Microsoft Defender Antivirus / MDE on Windows 11 (DetonatorAgent oracle)
**Lab period:** 17 December 2026, Defender signature 1.467.24.0
**Result:** ✅ **Already undetected at baseline** — no iterations or source changes needed

## Summary

The default Mythic Nomad-X beacon was detonated once with the same oracle and functionality check used for every other C2. Defender produced **no alerts**, the process started normally, and the beacon checked in to the Mythic server as a new callback. Since the baseline already satisfied the goal, Mutagen-ICE stopped immediately without analysis or implementation.

As with Xenon, this is a snapshot result for this lab configuration, Defender signature version and default build — not a general claim that Nomad-X is always undetected.

## Iterations

| Iter | Defender detection string | Detection trigger summary | Analysis (short) | Hypothesis (short) |
| --- | --- | --- | --- | --- |
| 1 (baseline check) | — (no detection) | No detection triggered at file write, launch, or runtime | Detonation returned `detected: false`, 0 alerts, execution started, and the functionality check received Mythic Nomad-X callback 7. Nothing in the default build matched Defender's signatures or ML profile in this environment. | None needed — the goal is already achieved, so no code change was made. |

## Walkthrough

### Chapter 1 — Baseline exploration

The unmodified Nomad-X executable was built and detonated through the oracle. Defender reported zero alerts across write, launch and execution. The functionality test confirmed the program executed and the beacon established callback `7` with the Mythic server.

The run ended with decision `goal_achieved` after one baseline check. No bypass iterations were performed, no source files were changed, and the original commit remained the best commit.

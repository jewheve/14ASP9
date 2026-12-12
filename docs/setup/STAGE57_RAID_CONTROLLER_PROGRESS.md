# Stage 57 progress — controller selector

The [follow-up analysis](STAGE57_RAID_SELECTORS.md) now covers the controller population loop, related array and disk selectors, separate package bindings and the level calculation. The original checkpoint below records the prior run.

Work resumed from the published [Stage 57 handoff](../RESUME.md). The RAIDXpert2 controller-selector review reached a documented local checkpoint.

- The focused offline check passed for all 32 catalogued options. GNU and LLVM agreed on 417 selected instruction boundaries.
- The unified offline replay recorded 48 passes, 9 skips and 3 failures because the historical checks require an unavailable `llvm-objdump` executable.
- Controller enumeration, the options rendered on the laptop and the native interpretation still require review. Stage 57 remains in progress.

## Follow-up replay with the LLVM library

The three missing-tool failures now have a reproducible path on systems with GNU objdump and a trusted LLVM shared library. The [new suite run](../../verification/stage57-llvm-suite.json) has 51 passes, 9 skips and 0 failures. The first 48 passing results and the nine skips were identical across the two runs. The original checkpoint above remains historical.

The new switch is opt-in. Without it the older scripts still require the LLVM command-line tool. The library path decodes each entire interval from its first byte and compares instruction boundaries and bytes with GNU. The chart test also requires the expected LEA mnemonic. The suite keeps its existing expected hashes, skip policy and separate opt-in for native slices. Only use libraries from a trusted local installation.

From the repository root, with the pinned extraction already in `local/work`, the matching FD in `local/WinPSCN24WW.fd` and a fresh output directory, the tested invocation was

```sh
python3 tests/test_llvm_window.py /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 scripts/run_recovery_checks.py local/work local/WinPSCN24WW.fd local/final --stage56-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so --z3-library /usr/lib/x86_64-linux-gnu/libz3.so.4 --legacy-llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
```

- Stage 8 checked 69 IA-32 instructions, 256 SPD scenarios and 54,048 mock events per build. The optimized and UBSan results matched. Stage 11 checked the chart-label reference and Stage 13 compared 915 instruction boundaries and 1,655 model cases. The seven synthetic decoder checks also passed against LLVM 17 and 19.
- Stage 12 remained skipped. Its 492 static boundaries matched in a separate decoder-only check. No native firmware slice ran. The other eight skips cover four ACPICA tasks, one emulator/TSV task, two matching tasks and one REA task. The Stage 56 audit covered 54 paths and 307 windows without Headless Ghidra. The eight synthetic flow checks ran separately within the suite.
- The original attempt lacked a local copy of the Stage 11 script. Restoring the exact tracked script and rerunning that task reproduced the missing executable. The library run passed the existing pinned output check. These results do not change any function-recovery status.

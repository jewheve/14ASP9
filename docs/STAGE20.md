# Stage 20 — source reconstruction foundation and EC common helper

Base commit: 364801e7db0eb7afb239161472ef19cb7b9988da. Read the current AGENTS.md and preserved all existing recovered files, tests, and history. No REA or Ghidra was needed for this stage.

## Reproduced inputs and prior evidence

The local PSCN24WW updater SHA-256 is 1db5bd13ad8e623c5df646aa8dbd3468e9838d58785e1d638326945a5e20f0a2; its local Git blob is c58ccb15eb7323be7d0468da752db2551db64fa7 and matches the root updater on GitHub. The remote binary could not be downloaded through the connector. Offline libarchive extraction of the exact FD member produced the pinned FD. The archived stage7 Python workflow regenerated all five PE/FFS/DEPEX/ACPI/HII reports byte-identically, including 489 independently checked PE headers. The 128 KiB EC and all four 32 KiB pieces match stage17 SHA-256 values. The three logical analysis view hashes are in verification/stage20-source-check.json. No original updater or full firmware executable was launched.

The archived stage8 dependency and HII scripts have the exact corresponding current Git blobs. They reproduced dependency-xrefs.json, debug-index.json, and hii-strings.json byte-identically. The archived verify_guid_equal.py and source also match their Git blobs. Both O2 and fail-fast UBSan builds passed 4097 previous GUID cases each and the previous hand-lifted Z3 AL model returned UNSAT. Reports match stage8 SHA-256 6b0e2c68fd7badb5a556b2be840edea3a69b19c92c7681d33a080730ba191b32. These 8194 repeated comparisons and two repeated model solver checks are not new recovery credit.

## Source tree, registry and build

The remote recovered directory contained exactly twelve C files. All twelve were copied locally and their Git blob hashes independently matched. The new evidence/functions.json registers the 15 prior exports and one new helper. It distinguishes five whole helpers tested within stated scopes (four historical plus one new) from eleven partial models. The registry is not a denominator of original functions. Inferred names and coordinates are explicit, unresolved method extents remain empty rather than fabricated. Legacy entries still need fuller original ABI/call-graph/state-effect records; the new EC helper includes these for its verified scope.

include/recovered.h defines consistent host-side declarations, not vendor ABI declarations. The first new source under src/ec/common/ is code_pointer.c. Existing files are left in recovered/ so historical scripts and source hashes remain valid. Incremental migration of the existing implementations requires a verified compatibility plan. No source was silently reclassified as fully recovered.

scripts/check_source_tree.py validates exact Git blobs, complete registration of C files under recovered/src/models, unique exported names, eight pinned original coordinate views and bounded evidence intervals. Both GCC C11 shared-library builds passed strict warnings, missing-prototype checks and no unresolved link symbols; nm reports exactly sixteen registered text exports in each. UBSan uses -fno-sanitize-recover=all. Five local negative cases (missing source, wrong blob, duplicate symbol, out-of-range span, unknown coordinate) were rejected. This builds host-side analysis code, not a target firmware image or an EC/BIOS linker layout.

## New EC common-code reconstruction

The original helper at common CODE [0x6f91,0x6f9d) is twelve bytes, ten instructions, SHA-256 7547c266b7edb42a915bcde03fe307df13b3a6355c0c3804fae93acb555b1bc1. It reads three bytes through MOVC indexed by DPTR and accumulates the bytes in R3/R2/R1. The last byte is also left in A. DPTR is preserved; no data-memory stores or callees occur within this helper. The bank1 call at CODE 0x9bb5 targets this helper. Names and tagged-pointer type are inferred from caller usage; code banking and physical mapping are still separate problems.

The recovered source uses an explicit 16-bit address wrap and a three-byte host result. The independent bounded instruction interpreter accepts only the five instruction forms actually present, enforces the exact helper hash and return boundary, and compares R3/R2/R1 and implicit A to compiled C on every DPTR value in each of three actual 64KiB code views, including wrap at 0xffff. 196608 input/view cases per build, 393216 total, passed; the input CODE buffers remain unchanged. Results reproduced byte-identically across repeated runs. The interpreter checks output semantics, not full flags, register-bank state, stack/RET behavior, cycle timing, interrupts, or all possible arbitrary CODE contents. Upstream emu8051 commit 5dc681275151c4a5d7b85ec9ff4ceb1b25abd5a8, opcodes.c Git blob 0bbf4c648fbbc1db6d65a3c475fcf8f7efe8c10c (movc_a_indir_a_dptr, mov_rx_a, mov_a_imm, clr_a, ret) was inspected for independent opcode semantics and address width; that upstream emulator was not built/run in this stage. This is scoped TESTED_EQUIVALENT for the complete helper's data outputs, not PROVEN_EQUIVALENT or an instruction-identical recompilation.

## Regression entry point and coverage

scripts/run_recovery_checks.py is an initial unified runner for 18 supported checks. It invokes the existing scripts rather than duplicating them, distinguishes PASS, FAIL, SKIPPED and NOT_SELECTED, compares pinned report hashes where supplied, and defaults to no native execution of original firmware slices. Native leaf testing requires explicit --audited-native. --require-all rejects skips and unselected checks. The selected smoke invocation actually passed source-tree, stage8-xrefs and stage8-hii; the other fifteen tasks were not selected/tested by the runner in this environment. Stage9 HOB payload and some historical extraction/parser checks are not yet integrated. See verification/stage20-suite.json; do not describe the entire suite as passed.

A fresh whole-FD uniform run scan (57 runs, 16999470 bytes including runs inside already recognized containers) and interval union reproduce 14933516 container bytes and the earlier 26432164 union. The EC span overlaps 14869 uniform bytes, adds 116203 otherwise undescribed bytes, and brings container/pattern/identified-EC union to 26548367 of 35611176 bytes. Remaining 9062809. These are descriptions of FD bytes, not executable or source equivalence. Historical counts and coordinates remain intact; current summary is separate. No new structural region is claimed for stage20.

## Reproduce from repository root

    python3 scripts/check_source_tree.py ../work-inventory/inventory ../WinPSCN24WW.fd
    python3 scripts/run_recovery_checks.py ../work-inventory ../WinPSCN24WW.fd ../check-output --only source-tree stage8-xrefs stage8-hii

Use a fresh output directory outside the checkout. Add tool arguments shown by --help in the other environment to run additional supported checks. Do not interpret absent tools, skipped checks or a matching report as new complete functional equivalence. All generated firmware/AML/EC views and listings stay local. The .gitignore is a convenience guard, not a security boundary. The current repository is public; review redistribution rights separately. No license assigned to vendor code.

## Remaining work

Direct clone failed due to DNS; local files were reconstructed from mounted archives, exact remote source text, and pinned original input. Ghidra, iASL, AcpiExec, SDCC and analyzeHeadless unavailable on PATH in this executor. No new dependency installation, device access or hardware writes. The full historical suite was not rerun. Next run all supported regression checks in the tool-equipped environment, integrate missing checks, preserve detailed Ghidra metadata, and recover connected BIOS/EC functions and complete modules. Resolve EC bank transitions, original target ABI/compiler and linker, full side effects, and original denominator before attempting firmware-wide coverage. No claim of bootability, 99% equivalence, or live RPM validation.

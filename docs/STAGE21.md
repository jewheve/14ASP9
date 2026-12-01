# Stage 21 — eight common EC arithmetic helpers

Base: 319bca33847c5bae934371ffe675d5d89d9e75a8. Rechecked the original updater, FD, decoded-main and the local PSEC24WW image against their pinned SHA-256 values. Continued the common CODE reconstruction without executing the updater or accessing hardware.

## Reconstructed source and scope

src/ec/common/alu32.c implements eight inferred helper entry points from the original common 32 KiB CODE region. All ranges are half-open CODE offsets in the pinned EC image. The operands are big-endian register tuples, R4..R7 and (for binary operations) R0..R3. These functions have no external calls or external-memory accesses in their audited instruction ranges. The projected state in include/recovered.h holds the selected R0..R7 bank, A, and CY; it is not the vendor C ABI or a full CPU.

| Inferred operation | Original CODE range | Instruction starts visited | Cases per build |
| --- | --- | ---: | ---: |
| 32-bit add | 0x6d0e–0x6d1b | 13 | 73988 |
| AND | 0x6e38–0x6e45 | 13 | 73988 |
| OR | 0x6e45–0x6e52 | 13 | 73988 |
| XOR | 0x6e52–0x6e5f | 13 | 73988 |
| complement | 0x6e5f–0x6e6c | 13 | 73988 |
| negation | 0x6e6c–0x6e7a | 14 | 73988 |
| logical right shift | 0x6ea1–0x6eb4 | 17 | 20992 |
| logical left shift | 0x6eb4–0x6ec7 | 17 | 20992 |

The original add discards incoming carry on its first ADD and propagates subsequent carries with ADDC. Negation clears CY before successive SUBB operations. Complement preserves the initial A and CY through exchanges. The logical shifts consume R0 as an unsigned byte count, return A=0 for a zero count and leave CY unchanged in that case. Nonzero shifts clear CY at the start of each one-bit pass, shift through all four bytes, consume R0, and leave the last shifted-out bit in CY. The C code explicitly handles counts >=32 without undefined C shifts. Names and grouping are inferred, not recovered vendor identifiers. A scan for literal long/absolute call/jump encodings found candidates for all eight entry points (including two bank1 long-jump candidates for add and AND); these are byte-pattern observations, not a validated call graph or proof of reachability.

## Differential verification

scripts/verify_ec_alu32.py reads the exact FD/EC, pins each helper range separately and interprets the original bytes using a restricted 8051 interpreter that rejects unexpected opcodes, out-of-range control flow and non-return. It compares all eight selected R registers, A and CY against two C11 compiled builds, O2 and O0 with fail-fast UBSan. It does not execute original bytes natively. The six non-shift helpers each receive a 66x66 edge-word matrix, every pair of byte values replicated across the four lanes, and 4096 deterministic random states. The shifts each receive all 256 counts across 66 edge words plus 4096 random states. Some generated states overlap; these are case counts, not unique states or all 32-bit word pairs.

All 485912 cases per build, 971824 comparisons across two builds, passed. The 117 original bytes contain 113 visited instruction starts. All routines reach the checked RET boundary in every case. The report reproduced byte-identically through the unified runner. Scope is TESTED_EQUIVALENT for this finite projected state; no full flags, register-bank selection, stack/return address, interrupts, timing or hardware equivalence. No formal proof was added.

Cross-check: inspected the exact upstream emu8051 revision 5dc681275151c4a5d7b85ec9ff4ceb1b25abd5a8, opcodes.c blob 0bbf4c648fbbc1db6d65a3c475fcf8f7efe8c10c, including add_a_rx, addc_a_rx, subb_a_rx, anl_a_rx, orl_a_rx, xrl_a_rx, xch_a_rx, cpl_a, clr_a, clr_c, rrc_a, rlc_a, jz_offset and djnz_rx_offset. Used the code only as an opcode-semantics cross-check, not as an executed independent emulator. Its add_solve_flags/sub_solve_flags calculate auxiliary carry with a low-three-bit mask (7) rather than the low nibble (15); this is a source-level concern, not a reproduced emulator failure or evidence that stage19's output comparison was wrong. AC/OV/parity are outside the new tests. Ghidra and the other environment's tools were unavailable here.

## Integration

Updated evidence/functions.json with original range hashes, projected ABI, effects, scope and results, and include/recovered.h with common state declarations. All 14 source files and 24 registered text exports link under the existing strict host-build check, in both builds. Historical files remain in place. The previous EC pointer test ran again (393216 comparisons); no new credit for it. The unified runner now has 19 tasks and the selected source-tree and stage21-alu32 tasks passed. The remaining 17 were not selected; no claim of complete regression. The source-tree checker does not validate the new per-range hashes itself; the separate ALU verifier does.

Reproduce offline from the repository root:

    python3 scripts/verify_ec_alu32.py ../WinPSCN24WW.fd
    python3 scripts/run_recovery_checks.py ../work-inventory ../WinPSCN24WW.fd ../check-output --only source-tree stage21-alu32

Use a fresh output directory. No new binary blobs or vendor decompiler output committed; no hardware writes, dependency installation, or target firmware build. Original function denominator and semantic coverage remain unknown. Next verify the actual call graph, remaining common arithmetic helpers (multiplication/division/comparison) and full architectural flags, then integrate callers and target ABI. Continue BIOS module reconstruction with the tool-equipped environment. Do not promote partial models merely because they link.

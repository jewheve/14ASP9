# Stage 23 — common CODE reads and DPTR index arithmetic

Base d8ebdc7ea438d67c46a85178a72dd91194b4a637. Reused the exact local FD and EC image verified by the new test and the stage22 provenance checker. No vendor executable launched and no hardware access. Three additional complete common CODE helper boundaries have 44 bytes and 33 instructions in total.

| Inferred function | Original CODE half-open | Original SHA-256 | Instructions |
| --- | --- | --- | ---: |
| ec_code_load_r4 | 0x6ef3–0x6f03 | 8aa6e03b5cc264c253e6f55b8da58558b87e900160f1d91f61139129c0b216ba | 13 |
| ec_code_load_r0 | 0x6f0f–0x6f1f | 7648ee85ec906925a38ec11a09e68a1e7a6848bea148219e7aa5a09c2a5ce23f | 13 |
| ec_dptr_add_product | 0x6f5c–0x6f68 | 5ae73a763515fd252bef899128e6d453b45d853ddc8d1f84751db497b4d532c1 | 7 |

Both CODE loads read four bytes using MOVC and the unchanged DPTR, with 16-bit address wrap; the two entries use R4..R7 and R0..R3 respectively, and A holds the final byte. B and other selected registers are unchanged; parity is updated. The index helper uses MUL AB, low-byte ADD and high-byte ADDC to compute DPTR plus the original unsigned A*B modulo 65536. A is the result high byte, B is the product high byte; CY/AC/OV are from the final ADDC and P from final A. No hardware registers outside the modeled DPL/DPH/A/B/PSW and selected R bank are touched. Stack/RET execution, interrupts, timing and live bank behavior are not modeled.

## Connected source evidence

In common CODE, the sequence at 0x72cd–0x72f5 contains LCALL 0x6f0f at 0x72da and LCALL 0x6ef3 at 0x72ec, interleaved with other arithmetic helpers and temporary register saves. At common 0x572, the call to 0x6f5c follows a load of B=2 and a constant DPTR, then is followed by MOVC reads. In logical bank1, the sequence 0x98a4–0x98d2 contains calls at 0x98ad, 0x98b9, 0x98c5, followed by MOVC or the earlier three-byte pointer loader. The decoded local instruction sequences support indexed table and shared runtime use. These call sites are candidates in exact pinned code; a validated entry-to-call reachability graph and original compiler/runtime identity remain open.

## Verification

src/ec/common/code_access.c reuses the stage22 register projection by typedef rather than inventing another state structure. scripts/verify_ec_code_access.py interprets bounded original instruction sequences and verifies all selected R registers, A, B, final PSW and DPTR. The reference ADD/ADDC overflow check uses signed arithmetic, whereas the C implementation uses carry-into-bit7 XOR carry-out. Each load tests every DPTR value in all three pinned 64KiB views (196608 cases per build each), with varying initial selected state and unchanged CODE buffers. The DPTR helper tests every pair of 8-bit A/B values at ten boundary DPTR values plus 8192 deterministic random states (663552 per build), including wrap and carry; the independent widened arithmetic expression also agrees. Both O2 and fail-fast UBSan builds pass 2113536 comparisons in total. Repeat output and runner output matched byte for byte. These are finite tests, not all DPTR/A/B combinations or arbitrary CODE buffers. No new symbolic proof or complete-function proof.

Extended registry v2 to 29 exports, 16 C files, three headers, 18 scoped whole helpers and 11 partial models. Both strict host builds link the 29 exports, verify 30 original range hashes and repeat the prior pointer tests. Local test registry is the field-equivalent projection described in stage22, not a clone of all descriptive metadata. The unified runner now has 23 tasks; source-tree, all three stage22 checks and stage23-code-access passed; other 18 unselected. No repeated case credited as new. All source/script/report blobs are checked against local values before publishing. No raw FD range or whole-firmware coverage increase.

## Reproduce

    python3 scripts/verify_ec_code_access.py ../WinPSCN24WW.fd
    python3 scripts/run_recovery_checks.py ../work-inventory ../WinPSCN24WW.fd ../check-output --z3-library /path/to/pinned/libz3.so.4 --only source-tree stage22-compare stage22-compare-proof stage22-registry-negative stage23-code-access

Ghidra/iASL/AcpiExec/SDCC remain absent from this executor. No new dependencies. Next use the tool-equipped environment for complete banked call graphs, full-module reconstruction, identifying exact compiler/runtime bytes and establishing target build/ABI; continue remaining common arithmetic and memory helpers, no physical I/O operations. Whole-firmware denominator and matching decompilation remain unknown.

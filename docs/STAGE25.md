# Stage 25 — recovery claim gates and missing regression coverage

Base 0c3cf045bca5e1b38fb28d9262018fd95064f136. Reused the exact stage24 local extracted inventory. No device access, installations or vendor code execution.

## Claims and evidence

The C registry remains exactly 29 exports, 18 scoped TESTED_EQUIVALENT whole helpers and 11 PARTIALLY_RECOVERED models. Read the actual remote registry and checked its kinds, statuses, scopes, ranges, unique symbols, case count metadata and the 19 referenced evidence files through GitHub. The new evidence/recovery-claims.json pins that reviewed registry blob and all referenced evidence blobs. scripts/check_recovery_claims.py rejects silent registry changes, unsupported kind/status combinations, empty scopes/ranges and missing, changed or external evidence. PROVEN_EQUIVALENT is deliberately rejected until a dedicated complete proof verifier is implemented. This is an explicit review/drift gate, not a proof checker or authenticated human approval. Changing both registry and review manifest can defeat drift detection; new claims must undergo actual evidence review and tests. Existing source-tree main now invokes the gate; previous range-negative tests retain their standalone range checks. Ten synthetic negative cases and the positive fixture passed. Full local checkout was unavailable due to DNS; the new gate was tested on fixtures, and the actual registry/evidence set reviewed via the connector, not an end-to-end local source-tree build.

## Historical SPD HOB regression

The existing stage9 C model and operand/mock test were recreated locally and their Git blobs matched exactly. Added scripts/verify_spd_hob_build.py to compile both O2 and fail-fast UBSan and invoke the historical test. Both 252-case runs passed, same stdout digest, 504 comparisons repeated (not new recovery). No original PE execution or full producer equivalence.

## Ghidra sample input hardening

The original stage19 Java generator uses a 22x22 edge matrix and 128 pairs from java.util.Random(0x557). The Python validator generates that exact ordered schedule; the 128 random pairs independently match OpenJDK 21.0.12.1. All 612 pairs are unique. Synthetic positive TSV and nine invalid cases pass/reject as expected. The revised verify_ec_fan_speed.py requires the full exact input schedule, four uint16 fields per row, optional explicit TSV SHA-256, and fail-fast UBSan for the C model. Python syntax checked; the stage19 Ghidra TSV and complete emu8051 environment are unavailable here, so the revised actual emulator comparison is NOT rerun. No claim that original Ghidra output bytes are pinned unless an actual digest is supplied. Preserve existing discrepancy evidence and report hash.

## Unified runner

Added six tasks, bringing the runner to 29. Stage24 matching and its independent search/COFF tests, stage25 HOB, synthetic claims and fan-input negative tests passed in a selected run. Each of these five reproduced its pinned report hash. 24 tasks NOT_SELECTED, including actual full source-tree and claims checks. No new semantic coverage or recovery credit. The local runner was recreated byte-identically from the base and the tested modified blob matches the committed blob. Run the remaining tasks in the equipped environment.

    python3 scripts/run_recovery_checks.py ../work-inventory ../WinPSCN24WW.fd ../check-output --matching-seeds ../work-inventory/disassembly-seeds.json --only stage24-match stage24-match-negative stage25-hob stage25-claims stage25-claims-negative stage25-fan-input-negative

Use a fresh output directory and exact stage7 seed report for the pinned matching check. --require-all requires every task, not a selected subset, and all relevant tool inputs. For stage19 supply --ghidra-tsv-sha256 when a trusted TSV digest is known. No full regression, target firmware link, live RPM or 99% equivalence claim.

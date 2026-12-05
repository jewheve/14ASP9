# Stage 55 — PSCN24WW BIOS setup architecture

**Status: in progress.** The static reference and bounded executable paths below are available for use. Runtime menu enumeration, the complete factory and engineering entry policy, the board applicability of hidden forms, and the complete setting-to-hardware map remain open in Stage 55.

The input is the original Lenovo Yoga Pro 7 14ASP9 PSCN24WW updater. Its SHA-256 is `1db5bd13ad8e623c5df646aa8dbd3468e9838d58785e1d638326945a5e20f0a2`. Offline extraction yielded the pinned FD `5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff`. The decoded main stream is `6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a`. Its offsets, the offsets of the other 13 analyzed streams, and the PE file and PE RVA coordinates have separate meanings. Sources are [firmware provenance](../firmware/SOURCES.json), [Lenovo DS570271](https://support.lenovo.com/us/en/downloads/ds570271), and [stream identities](../evidence/setup/inventory.json).

| Result | Evidence | Boundary |
| --- | --- | --- |
| Reconciled the prior HII inventory | 41 forms packages, 41 FormSet records, 330 forms, 2,339 questions, 47 VarStore declarations, 1,852 condition or rule records | FormSet GUIDs may repeat across distinct package instances. No runtime enumeration. |
| Extended HII framing | 115 generated arrays or package lists and 188 packages, including an additional generated-array string package, three image packages and an END package | The additional string package is the x-UEFI language member of a Broadcom generated array that the Stage 8 standalone scanner did not count. Stage 8's 142 standalone string candidates still reproduce. |
| Screened the full known PE set for selected setup data and instructions | 489 unique PEs and 472 DEPEX sections. Exact literals, mapped operands, and separate reviewed paths appear in the database. | This exploration covers named probes and stops short of complete executable semantics for each PE. |
| Traced a BDS application entry, SetupUtility registration, internal browser filtering and persistence | `S55-BDS-APP`, `S55-APP-SENDFORM`, `S55-SETUP-REGISTER`, `S55-BROWSER-PROFILE`, `S55-SETUP-SAVE` | Audited registration paths cover all 41 static FormSet instances. All routes are statically scoped. |
| Traced two power-policy consumers | `S55-AOD-PCD` → `S55-NBIO-SMU`, and `S55-PMF-APPLY` | SMU acceptance, live values, and policy precedence on the laptop remain unknown. |

## Reference

- [Architecture](setup/ARCHITECTURE.md) documents registration, browser selection, routing and persistence.
- [Interface map](setup/INTERFACE_MAP.md) indexes the FormSet instances and examples of their relationships.
- [Activation map](setup/ACTIVATION_MAP.md) documents IFR conditions, table-based filtering and manufacturing state.
- [Entry points](setup/ENTRY_POINTS.md) follows BDS, internal calls and Lenovo's Novo service.
- [Variable map](setup/VARIABLE_MAP.md) resolves the storage and selected consumers.
- [Settings map](setup/SETTINGS_MAP.md) describes the full static question index and confirmed applications.
- [Power and thermal](setup/POWER_THERMAL_MAP.md) maps the AMD and Lenovo paths and the principal conflicts.
- [Open findings](setup/UNKNOWN.md) records the evidence required to close Stage 55.
- [Database schema and queries](../evidence/setup/README.md) describe the central evidence records and local reproduction.

## Results that affect interpretation

- `STATIC_VERIFIED`. `CrbItem` can cause the browser to select fewer HII handles from its candidate list. The two verified tables omit AMD Overclocking, AMD PMF Feature, and Advance. The longer table includes Main, Advanced, Power, AMD PBS, and AMD CBS. This proves what the helper would select when called with the corresponding list and value. It leaves the live producer, the outer predicate and authorized reachability open. See `S55-BROWSER-PROFILE` and `U55-MFG`.
- `STATIC_VERIFIED`. The AOD thermal limit reaches an AMD PCD setter on a conditional PEI branch. AmdNbioPei reads the same PCD and sends a nonzero value to an SMU message path. Both the IFR condition and the audited PEI writer test PBO selection 2 and thermal control 1. The PEI code loads 2 into BL before the comparison, and both ends use the exact same PCD namespace GUID. Runtime value provenance and precedence remain open. See `S55-AOD-PCD`, `S55-NBIO-SMU`, and `U55-AOD`.
- `STATIC_VERIFIED`. PMF's board DXE reads a PE HII package list and registers it. After registration, a different branch looks up the AMD CPM policy table and consumes PMF question fields. The PEIM checks PMF Device Support before publishing its default table. These are distinct from the browser profile decision. See `S55-PMF-REGISTER` and `S55-PMF-APPLY`.
- `UNKNOWN`. The analyzed image and references did not establish a supported all-interfaces engineering entry for this board. A variable reference, SMM writer, EFI class, or valid HII package does not establish permission, device compatibility, safe application, or a public entry route.

## Verification and boundaries

The [Stage 55 verification report](../verification/stage55-setup.json) records an independent IFRExtractor-RS v1.6.1 check of decoded-main opcode coordinates and lengths. The [xref summary](../evidence/setup/xref-summary.json) records GNU and LLVM instruction-length checks at selected starts. The audited executable windows have separate original byte-range hashes and canonical module IDs. Ghidra 12.2 was run locally against 16 selected PEs to resolve function and argument candidates, with original instructions reviewed for the published paths. The proprietary analysis listings were kept local.

The [unified regression](../verification/stage55-suite.json) passed 53 checks, skipped five and failed none with restored pinned LLVM and ACPICA. The initial run lacked the required LLVM executable for three historical checks. All three passed after restoring the pinned tools. The final skips were the opt-in historical native leaf, the EC sampler without its pinned TSV/emulator, two checks without compiler-matching seeds, and the historical REA fixture without its input report. The source registry was not promoted.

Evidence states used here are `STATIC_VERIFIED` for original data or executable instructions in the specified scope, `OFFLINE_TESTED` for the reported fixtures, `OWNER_REPORTED` for a statement from the owner, `INFERRED` for an interpretation beyond the original evidence, and `UNKNOWN` for an unresolved claim. The owner's AMD PSB report remains `OWNER_REPORTED`. This work ran offline on extracted data and did not write firmware, EFI variables or hardware.

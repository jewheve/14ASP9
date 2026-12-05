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
| Resolved browser eligibility, capability projection and selected entry branches | `S55-BROWSER-CONTEXT`, `S55-AOD-CAPABILITY`, `S55-BDS-FWUI`, `S55-NOVO-BDS`, and `S55-LOADFILE-HANDLERS` | Evidence establishes the executable predicates and private routes. Physical triggers, live HII contents and documented engineering access remain open. |
| Traced a shared AOD/CBS sustained-power token and two ordered PPT send groups | `S55-CBS-SMARTSHIFT-PPT` and `S55-CBS-AOD-PPT-ORDER` | The actual order of the competing PCD writers and the final accepted hardware policy remain open. |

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

- `STATIC_VERIFIED`. The browser applies the `CrbItem` profile when a parsed FormSet has the Insyde System Setup GUID as its first class GUID. It uses the result to build a navigation index over original handles. Both profiles omit AMD Overclocking, AMD PMF Feature, and Advance. The longer profile includes Main, Advanced, Power, AMD PBS, and AMD CBS. See `S55-BROWSER-CONTEXT` and `S55-BROWSER-PROFILE`.
- `STATIC_VERIFIED`. AOD's capacity query through both NBIO phases feeds a 786-byte GUID HOB. DXE derives `AodSetupStx+0x04` from effective bit 1, can fall back to the HOB when protocol discovery fails, and can remove the AMD Overclocking HII package when the capability path returns Unsupported. See `S55-AOD-PEI-CAPABILITY`, `S55-AOD-NBIO-QUERY`, `S55-AOD-CAPABILITY` and `S55-AOD-REMOVE`.
- `STATIC_VERIFIED`. The AOD thermal limit reaches an AMD PCD setter on a conditional PEI branch. AmdNbioPei reads the same PCD and sends a nonzero value to an SMU message path. Both the IFR condition and the audited PEI writer test PBO selection 2 and thermal control 1. The PEI code loads 2 into BL before the comparison, and both ends use the exact same PCD namespace GUID. Runtime value provenance and precedence remain open. See `S55-AOD-PCD`, `S55-NBIO-SMU`, and `U55-AOD`.
- `STATIC_VERIFIED`. PMF's board DXE registers its HII package, reads or initializes `PmfSetupVar`, validates it, and then attempts to project selected fields into a CPM policy table. Cleanup is specific to the failing branch. The PEIM checks PMF Device Support before publishing its default table. See `S55-PMF-REGISTER-DECISIONS` and `S55-PMF-APPLY`.
- `STATIC_VERIFIED`. BDS checks UEFI OS-indication bit 0 in both the request and support mask before invoking SetupUtilityApp. A separate Lenovo route dispatches Novo selections to setup, the diagnostics application, or other internal boot actions. Front Page and Device Manager have internal LoadFile methods. See `S55-BDS-FWUI`, `S55-NOVO-BDS`, and `S55-LOADFILE-HANDLERS`.
- `OWNER_REPORTED`. On the owner's 14ASP9, `CrbItem = 0x16` exposed advanced menus, `AodSetupStx` returned 1 at data offset `0x04`, and `efibootmgr` showed no pre-existing Front Page or Device Manager boot entries. The record scopes and related executable paths are in [observations.json](../evidence/setup/observations.json).
- `UNKNOWN`. The analyzed image and references did not establish a supported all-interfaces engineering entry for this board. A variable reference, SMM writer, EFI class, or valid HII package does not establish permission, device compatibility, safe application, or a public entry route.

## REA and independent engines

REA 7.0.0 was reproduced from the release archive and an isolated local npm installation using the exact source lockfile. The audit covered its CLI and MCP adapters, built-in UEFI/PE analyzers, provider selection and capability declarations, Ghidra launcher/client and Java scripts, and Kuna's CLI, provider adapter and analysis formats. The reviewed source and docs are pinned at [REA fc6867c](https://github.com/morluto/rea/tree/fc6867c5145d81031fe7637a56b75e4b720f20c9), with [Kuna v1.1000](https://github.com/Noelo-Lab/kuna/tree/a42c0364798cec80c4363fee0519f0f65b86d5e1).

| Route | Result and limits |
| --- | --- |
| REA CLI UEFI/PE | Rebuilt the FD, main and AMD PEI fixture runs and reproduced the pinned Stage 30 report. The targeted extraction at decoded-main FFS offset `14458976` exported five sections and the pinned AodDxe PE. The PE resource analyzer independently located the byte-identical PMF HII resource. |
| REA MCP production stdio | `mcp doctor` completed handshake and catalog comparison for 274 tools and six prompts, then successfully called a target-free `binary_session`. A direct MCP `inspect_pe_resources` call independently returned the same PMF resource digest as the CLI. |
| REA-managed Ghidra | `doctor` succeeded. Actual analysis failed at the Unix-socket bridge, including after opening an existing project. A separate local AF_UNIX bind received `EPERM`. The pinned provider selects that transport on Linux and its authenticated TCP listener on Windows. |
| Standalone Ghidra Headless and unmodified REA seed adapter | A table-derived `f3d8` function seed enabled four AodDxe function audits on Ghidra 12.2 with Temurin 25. GNU and LLVM independently confirmed the instruction starts/widths. The native batch entry uses ordinary file input and requires no bridge socket. |
| REA Kuna and standalone Kuna | A local work directory fixed its default workspace failure. REA `function` yielded assembly and decompilation for H2O RVA `0x20f0`. Its own capability report shows no CFG blocks or typed references. The literal trace found one `CrbItem` match and zero references. Direct original code proves calls omitted by automatic reference recovery. REA did not discover AOD's address-taken entry automatically. Direct Kuna decompilation with the table-verified function extent and raw p-code on the byte-4 projection succeeded. |
| Other providers and integrations | Source and docs distinguish configured IDA and Hopper engines, Cutter's live Rizin bridge and JEB workflows. Those installed providers were unavailable for this offline Linux pass. Browser, app capture, instrumentation and target runtime mechanisms add no verification of the selected static firmware paths and were outside this read-only analysis. |

The [tool report](../verification/stage55-tools.json) records versions, input identities, output hashes and exact checked instruction ranges. [Replay commands](../evidence/setup/README.md) cover the provider-independent fallbacks.

## Verification and boundaries

The [Stage 55 verification report](../verification/stage55-setup.json) records an independent IFRExtractor-RS v1.6.1 check of decoded-main opcode coordinates and lengths. The [xref summary](../evidence/setup/xref-summary.json) records GNU and LLVM instruction-length checks at selected starts. The audited executable windows have separate original byte-range hashes and canonical module IDs. Ghidra 12.2 was run locally against 16 selected PEs to resolve function and argument candidates, with original instructions reviewed for the published paths. The proprietary analysis listings were kept local.

The [unified regression](../verification/stage55-suite.json) passed 54 checks, skipped four and failed none with restored pinned LLVM, ACPICA and fresh REA output. The skips were the opt-in historical native leaf, the EC sampler without its pinned TSV and emulator, and two historical compiler-matching checks without seeds. The source registry has no promotions.

Evidence states used here are `STATIC_VERIFIED` for original data or executable instructions in the specified scope, `OFFLINE_TESTED` for the reported fixtures, `OWNER_REPORTED` for a statement from the owner, `INFERRED` for an interpretation beyond the original evidence, and `UNKNOWN` for an unresolved claim. The owner's AMD PSB report remains `OWNER_REPORTED`. This work ran offline on extracted data and did not write firmware, EFI variables or hardware.

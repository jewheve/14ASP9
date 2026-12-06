# Stage 56 — PSCN24WW interfaces and setting behavior

**In progress.** [Stage 55](STAGE55.md) closed on 2026-12-06 as the engineering reference baseline for this analysis. The [existing setup evidence](../evidence/setup/README.md) remains the central database. All 11 [open records](setup/UNKNOWN.md) carry forward with their original status and IDs. The input remains the Lenovo Yoga Pro 7 14ASP9 PSCN24WW image identified in [firmware provenance](../firmware/SOURCES.json).

## Scope and evidence standard

Inventory HII, dynamically created forms, internal applications, and non-HII interfaces. For each route trace dispatch and installation, registration and removal, filters, physical and firmware inputs, mode and hardware dependencies, and the eventual display call. Confirm official engineering or diagnostic entry only with model-specific evidence and within the documented authorization boundary.

Record each question or internal field in its own execution context. The independent lifecycle checkpoints are firmware presence, interface registration, visibility, editability, validation, save, retention across reboot, native read, application gates, delivery to a consumer, consumer acceptance, and the continuing effect after later policy. A value-class record must specify its route and evidence. Distinguish UI declarations from Config Access, runtime storage and controller effects.

Track effective boot/event order, shared writers, dependencies and board applicability alongside the decision. Cover CPU, memory, graphics, power/thermal/fans, charging and battery, PCIe, USB/USB4, storage/RAID, networking, ACPI, boot/resume, platform management, diagnostics/service and security policies. Trace Lenovo, AMD and Insyde paths across these areas.

Use `STATIC_VERIFIED`, `OFFLINE_TESTED`, `OWNER_REPORTED`, `INFERRED` and `UNKNOWN` for evidence. Report hashes and coordinate domains, success and failure branches, call and data edges, verification method and limits. Make claims and progress queryable under `evidence/setup/`. Keep original images/extracts and full vendor-derived listings local.

## Baseline and completion

The inherited catalog has 41 static FormSet records, 57 reviewed interface inventory records, 2,339 IFR question records and 47 VarStore declarations. These denominators describe the existing catalog. Distinct fields, reachable interfaces, final consumers and board-visible states need separate evidence and denominators.

Stage 56 remains active across checkpoints until every available firmware path in scope has been investigated and each unresolved outcome has a specific blocker and required evidence. Use supported read-only evidence acquisition for missing board state. Firmware, EC, live setup variables and trust protections are outside the write scope.

## Checkpoint 1 — BDS and storage paths

| Decision | Original behavior | Evidence |
| --- | --- | --- |
| BDS storage gate | A successful read supplies the 700-byte Setup buffer. After the earlier boot-mode branch, nonzero PCD `0x20000034` short circuits the predicate. With zero PCD, both bytes at +0x39 and +0x112 must equal 1 for this marker request. The two IFR views of +0x39 offer only AHCI (2). | `S56-BDS-RAID`, BDS RVAs `0x2b09d`, `0x2fd74`, `0x2b230–0x2b271` |
| DxePlatform storage gate | The first RAIDXpert2 DEPEX marker has a separate producer. This producer skips its install request if Setup byte +0x79 equals 1. Five IFR question records share that declared coordinate, including four anonymous numeric views and one anonymous OneOf. | `S56-PLATFORM-RAID`, DxePlatform RVAs `0x1269`, `0x1313–0x1345`, `0x4850` |
| Delayed storage selector | An exact-success storage protocol lookup sets state +0x29. On other lookup statuses, the fallback reads the same named Setup variable and copies a 230-byte prefix. Exact read success and internal byte +0xa2 equal to 1 set the same state. The caller writes the returned status byte and uses separate state +0x2b for a further marker branch. | `S56-DELAY-RAID`, DelayUefiRaidOprom RVAs `0x946–0x9a6`, `0x286c`, `0x1f24` |
| RAIDXpert2 main Config Access | The early installation uses a three-slot table at +0x59b08. ExtractConfig and RouteConfig return `EFI_NOT_FOUND` with valid pointers. For RAID Level question 0x3416, CHANGING and CHANGED acknowledge the callback without reading the level. RETRIEVE returns `EFI_UNSUPPORTED` on this handler. | `S56-RAID-CONFIG`, RAIDXpert2 RVAs `0x493`, `0x30a3c`, `0x30a60`, `0x30a84` |
| BDS UI selection | After possible policy rewrites, selector 1 invokes the SetupUtilityApp firmware-volume path. Selector 2 dispatches the Boot Manager device path. Selector 3 invokes the Lenovo protocol member when available. Front Page publishes a different LoadFile device path and has its own Boot Manager child call. | `S56-BDS-UI-BRANCH`, BDS RVAs `0x2ba0b`, `0x2c642–0x2c698` |

`STATIC_VERIFIED` applies to the named code paths. The [executable evidence](../evidence/setup/paths-stage56.json) pairs each assertion with original PEs and checks. The [verification report](../verification/stage56-setup.json) gives module, PE offset, instruction-window and source byte hashes. Established identities, callsites and early-outs are searchable through the [settings lifecycle](setup/LIFECYCLE.md). Board dispatch order, effective PCD inputs, RAID form lifetime, the Create Array working buffer, and actual controller acceptance remain open. The current supported 14ASP9 configurations list one M.2 storage slot. AMD's public RAIDXpert2 guide describes broader families and releases. The model-specific browser policy and controller support still require device-specific evidence. [Lenovo PSREF](https://psref.lenovo.com/syspool/Sys/PDF/Yoga/Yoga_Pro_7_14ASP9/Yoga_Pro_7_14ASP9_Spec.pdf) · [AMD RAIDXpert2 User Guide 53987 rev. 3.12](https://drivers.amd.com/relnotes/amd-raidxpert2_user_guide_3.12.pdf)

The [UEFI 2.11 definition](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html#efi-hii-configuration-access-protocol) and [EDK II edk2-stable202508 header](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiConfigAccess.h) establish the member order and browser-action names. PSCN24WW itself establishes the selected members' behavior. A successful callback does not establish an accepted setting or controller request. The route rejection is for the early main package Config Access instance. Additional dynamic instances and browser-buffer routes require separate tracing.

## Tool and vendor evidence

`OFFLINE_TESTED`. The unified runner reports 55 passes, four skips and zero failures. The Stage 56 task checked 26 original instruction windows covering 688 instructions with overlap and executed 138 bounded p-code fixtures. The skips retain the documented inputs for Stage 12 native execution, Stage 19 EC speed and two Stage 24 compiler-matching checks. [Unified report](../verification/stage56-suite.json) · [Stage 56 verification](../verification/stage56-setup.json)

| Tool or route | Stage 56 use | Limit |
| --- | --- | --- |
| REA 7.0.0 CLI and MCP | Replayed local UEFI inspection and extraction. The MCP doctor matched 274 tools and six prompts and completed a production stdio request. | Extraction and protocol readiness establish those operations. |
| REA with Kuna 1.1000 | Analyzed the RAID PE entry at `0x320`. REA's procedure inventory rejected the table-derived address `0x30a60`. | An inventory miss can coexist with the original installed pointer. |
| Kuna standalone | Explicit bounded `--define-function` and raw p-code resolved `0x30a60`. | Verified original instruction behavior independently with GNU, LLVM and Ghidra. |
| REA-managed Ghidra | The upstream `GHIDRA_INSTALL_DIR` setting and pinned JDK pass tool selection. A real RAID function attempt hits the Linux Unix-socket permission boundary. | The pinned Linux path chooses Unix socket. The pinned Windows branch uses a separate supported authenticated transport. |
| Ghidra Headless and REA seed adapter | Imported read-only and recreated all three RAID Config Access entries from the original descriptor. Ghidra p-code ran the bounded cases in [the verifier](../scripts/Stage56DecisionAudit.java). | The fixtures use synthetic state and stop before firmware services, controller transactions and hardware. |
| GNU, LLVM and ACPICA | GNU original instruction spans were byte-checked and compared with LLVM. The unified regression replays AML with pinned ACPICA and the recorded historical inputs. | The AML checks preserve their individually documented scopes. |

The code review used [REA fc6867c](https://github.com/morluto/rea/tree/fc6867c5145d81031fe7637a56b75e4b720f20c9) `src/ghidra/GhidraProviderClient.ts`, `src/ghidra/GhidraTransport.ts`, `bridge/ghidra/ReaGhidraBridge.java`, and `src/kuna/KunaInventoryIndex.ts`. Function selection in the Kuna path depends on its indexed procedure starts. `GhidraProviderClient.ts` selects transport by installed host platform, and the Java bridge checks the chosen descriptor. [Kuna a42c036](https://github.com/Noelo-Lab/kuna/tree/a42c0364798cec80c4363fee0519f0f65b86d5e1) documents and implements explicit function bounds for the standalone lane. The [tool report](../verification/stage56-tools.json) records the versions, probe outcomes and digests.

Insyde documents H2ODDT as an optional engineering debugger. Lenovo documents separate vendor diagnostics, including its bootable UEFI product and a list of models with preloaded diagnostics. The preloaded diagnostics support notice's model list does not identify 14ASP9. The exact PSCN24WW image separately contains the Novo diagnostics route in `S55-NOVO-BDS`. **NOT FOUND** for model-specific H2ODDT enablement or a public authorized engineering root in these sources. The owner observations remain scoped separately. [Insyde mobile firmware brief](https://www.insyde.com/sites/default/files/downloads/InsydeH2O-Mobile.pdf) · [Lenovo preloaded diagnostics HT516007](https://pcsupport.lenovo.com/gb/en/solutions/ht516007) · [Lenovo diagnostics DS030861](https://pcsupport.lenovo.com/us/en/downloads/ds030861)

Insyde also documents H2OIDE for its firmware development workflow. AMD describes openSIL as a silicon-initialization development reference, and the public PI package specifies the Genoa proof-of-concept target. These references describe development environments. **NOT FOUND** for an AMD or Insyde public engineering activation procedure tied to PSCN24WW and this board. [Insyde Development Tools](https://www.insyde.com/products/development-tools/) · [AMD openSIL](https://www.amd.com/en/blogs/2023/empowering-the-industry-with-open-system-firmware-.html) · [AMD PI Genoa reference](https://github.com/openSIL/amd_firmwares/tree/genoa_poc)

## Checkpoint 2 — AMD PBS defaults and internal applications

`STATIC_VERIFIED`. BDS reads `AMD_PBS_SETUP` through the exact name and GUID declared by AMD PBS. The copy route at RVA `0x2fdec` requires an initial `EFI_BUFFER_TOO_SMALL` with size 384, then an exact-success second read. It copies the store as a whole. Allocation failure returns `EFI_OUT_OF_RESOURCES`. A failed or warning second read propagates its status without copying or entering the fallback. One caller tests only the sign of the returned status, so a hypothetical warning and buffer contents require distinct treatment. The fallback begins on other initial statuses or sizes and initializes a different working buffer. See `S56-BDS-PBS-LOAD` and `L56-BDS-PBS-DEFAULTS`.

| PBS question | Working fallback | Value boundary |
| --- | --- | --- |
| Special Display Features and Primary Video Adaptor | +0x04 = 4 and +0x05 = 1 | Defaults encode HybridGraphics and IGD as separate fields. Runtime effect and precedence remain open. |
| Sensor Fusion User Mode Driver | +0x33 = 1 | The fallback wrapper also sets this byte after the initializer reports success. |
| NVMe RAID mode and USB4 D3 | +0x45 = 0 and +0x84 = 0 | These are local defaults. The earlier BDS RAID marker predicates read `Setup` under a different GUID. |
| APIC Software Enable | +0x85 = 1 | A 16-bit write at +0x84 supplies the two separate fields in little-endian order. |
| Reserved Memory For MP2 | +0x86 = 0, corresponding to 128 KiB in IFR | IFR Disabled uses 255. The fallback wrapper contains a 255-to-zero branch, but its initializer already stores zero in this field. The exact-success read/copy skips the wrapper. |

The byte load at BDS RVA `0x29b87` is a coordinate trap. The copy begins at `RBP+0x40`, so its `[RBP+0x45]` is PBS **+0x05**, the primary video adaptor field. The actual PBS +0x45 reader still needs an independent trace. The consumer's behavior beyond the copy and fallback and the conditions on the 14ASP9 remain in `U56-PBS-CONSUMERS`.

| App | Verified route | Boundary |
| --- | --- | --- |
| SetupUtilityApp | BDS firmware-volume load and HII browser dispatch | Retained Stage 55 interface and path IDs. |
| UefiDiagnosticsApp | Novo and Lenovo protocol handoff | Retained Stage 55 interface and path IDs. |
| CapsuleUpdateApp | BDS enumerates FV2, checks the exact app file, and attempts LoadImage and StartImage | Offline analysis of the internal loader. |
| CbmrApp | CbmrDriver publishes and removes the protocol used by the app. The recovery title passes through the local renderer to UEFI ConOut OutputString. | This rendering path uses native text output. The application also probes HII Database. Root dispatch and board support remain open. |

The application inventory joins the four original EFI application PEs to their FFS type and entry records. Two were already indexed as interfaces. The two additional entries extend the same database. The recovery title link follows CbmrApp RVAs `0x835b` → `0x843a` → `0x8bbd` → `0x8aca` → `0x888a`. The protocol dependency is separately corroborated by the application's lookup at `0x64eb` and CbmrDriver's install and uninstall operands. Lenovo's public Connected System Recovery article describes applicable ThinkPad models. A supported 14ASP9 launch or recovery workflow remains unresolved. [Application records](../evidence/setup/app-interfaces.json) · [UEFI 2.11 console protocol](https://uefi.org/specs/UEFI/2.11/12_Protocols_Console_Support.html#simple-text-output-protocol) · [EDK II SimpleTextOut.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/SimpleTextOut.h) · [Lenovo HT517006](https://pcsupport.lenovo.com/us/en/solutions/ht517006)

## Current verification and coverage

`OFFLINE_TESTED`. The unified suite passed 55 checks, with four documented skips and zero failures. Three original PEs ran the 191 bounded cases in four scopes. The new PBS scope contributes 53 cases for read shape, read status, synthetic sentinel behavior and default fields. The 44 selected original instruction windows cover eight paths, with original PE and byte hashes. The independent IFR replay and the unchanged Stage 55 native verifier reproduced the reference report byte-for-byte. [Unified result](../verification/stage56-suite.json) · [Native report](../verification/stage56-setup.json) · [Reproduced Stage 55 reference](../verification/stage55-setup.json)

Eight IFR records are linked to verified native field reads, and seven distinct PBS question records are linked to a verified whole-store copy and working defaults. The whole-store result supplies no per-field consumer count. One question has a scoped Config Access routing rejection and a scoped callback ignore. The current cases provide zero board-verified hardware applications, board incompatibility proofs or complete value-domain acceptance decisions. All 11 inherited and four new open records remain active. [Reproducible denominators](../COVERAGE.json) · [Open evidence](setup/UNKNOWN.md)

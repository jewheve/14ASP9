# Stage 56 — PSCN24WW interfaces and setting behavior

**Closed on 2026-12-06 as the semantic-analysis baseline by owner direction.** This is an administrative stage boundary, not a claim that Stage 56's analytical goals are complete. The [existing setup evidence](../evidence/setup/README.md) remains the central database. All 11 inherited and 15 Stage 56 open records carry forward with their original status and IDs. The input remains the Lenovo Yoga Pro 7 14ASP9 PSCN24WW image identified in [firmware provenance](../firmware/SOURCES.json).

## Administrative closure and carry-forward

Stage 56 preserves the semantic baseline: 489 inventoried PE modules, 41 static FormSet instances, 57 reviewed interface records, 2,339 IFR questions, 47 VarStore declarations, and 54 reviewed native paths through checkpoint 13. The current lifecycle query reports scoped evidence on 232 questions and no scoped lifecycle evidence on 2,107. Its historical unified replay records 56 passes, four skips and zero failures. These counts describe their named databases and historical test run; they do not establish complete BIOS understanding or resolve remaining behavior.

The 11 inherited U55 records, 15 U56 records, 193 variable-call candidates and all unreviewed extraction, condition, field and path leads remain open. Existing evidence statuses and IDs are unchanged by this closure. Continue their investigation in Stage 57, preserving the original distinction between verified evidence, candidates and unresolved outcomes.

## Scope and evidence standard

Inventory HII, dynamically created forms, internal applications, and non-HII interfaces. For each route trace dispatch and installation, registration and removal, filters, physical and firmware inputs, mode and hardware dependencies, and the eventual display call. Confirm official engineering or diagnostic entry only with model-specific evidence and within the documented authorization boundary.

Record each question or internal field in its own execution context. The independent lifecycle checkpoints are firmware presence, interface registration, visibility, editability, validation, save, retention across reboot, initialization, native read, application gates, delivery to a consumer, consumer acceptance, and the continuing effect after later policy. A value-class record must specify its route and evidence. Distinguish UI declarations from Config Access, runtime storage and controller effects.

Track effective boot/event order, shared writers, dependencies and board applicability alongside the decision. Cover CPU, memory, graphics, power/thermal/fans, charging and battery, PCIe, USB/USB4, storage/RAID, networking, ACPI, boot/resume, platform management, diagnostics/service and security policies. Trace Lenovo, AMD and Insyde paths across these areas.

Use `STATIC_VERIFIED`, `OFFLINE_TESTED`, `OWNER_REPORTED`, `INFERRED` and `UNKNOWN` for evidence. Report hashes and coordinate domains, success and failure branches, call and data edges, verification method and limits. Make claims and progress queryable under `evidence/setup/`. Keep original images/extracts and full vendor-derived listings local.

## Baseline and completion

The inherited catalog has 41 static FormSet records, 57 reviewed interface inventory records, 2,339 IFR question records and 47 VarStore declarations. These denominators describe the existing catalog. Distinct fields, reachable interfaces, final consumers and board-visible states need separate evidence and denominators.

Stage 56 remains active across checkpoints until every available firmware path in scope has been investigated and each unresolved outcome has a specific blocker and required evidence. Use supported read-only evidence acquisition for missing board state. Firmware, EC, live setup variables and trust protections are outside the write scope.

## Checkpoint 1 — BDS and storage paths

**Stage 57 scope note.** The [package binding audit](setup/STAGE57_RAID_SELECTORS.md) associates the early table with File Explorer. The historical 0x3416 fixture still describes that handler. The RAID forms have a different callback at 0x19a40. Treat any earlier attribution of this fixture to the main RAID package as under review.

| Decision | Original behavior | Evidence |
| --- | --- | --- |
| BDS storage gate | A successful read supplies the 700-byte Setup buffer. After the earlier boot-mode branch, nonzero PCD `0x20000034` short circuits the predicate. With zero PCD, both bytes at +0x39 and +0x112 must equal 1 for this marker request. The two IFR views of +0x39 offer only AHCI (2). | `S56-BDS-RAID`, BDS RVAs `0x2b09d`, `0x2fd74`, `0x2b230–0x2b271` |
| DxePlatform storage gate | The first RAIDXpert2 DEPEX marker has a separate producer. This producer skips its install request if Setup byte +0x79 equals 1. Five IFR question records share that declared coordinate, including four anonymous numeric views and one anonymous OneOf. | `S56-PLATFORM-RAID`, DxePlatform RVAs `0x1269`, `0x1313–0x1345`, `0x4850` |
| Delayed storage selector | An exact-success storage protocol lookup sets state +0x29. On other lookup statuses, the fallback reads the same named Setup variable and copies a 230-byte prefix. Exact success of the prefix helper and byte +0xe2 equal to 1 set the same state. The caller writes the returned Boolean and uses separate state +0x2b for a further marker branch. | `S56-DELAY-RAID`, DelayUefiRaidOprom RVAs `0x946–0x9a6`, `0x286c`, `0x1f24`. See the checkpoint 4 coordinate correction. |
| RAIDXpert2 early Config Access fixture | The early installation uses a three-slot table at +0x59b08. ExtractConfig and RouteConfig return `EFI_NOT_FOUND` with valid pointers. With test input 0x3416, CHANGING and CHANGED acknowledge the callback without reading the level. RETRIEVE returns `EFI_UNSUPPORTED` on this handler. | `S56-RAID-CONFIG`, RAIDXpert2 RVAs `0x493`, `0x30a3c`, `0x30a60`, `0x30a84` |
| BDS UI selection | After possible policy rewrites, selector 1 invokes the SetupUtilityApp firmware-volume path. Selector 2 dispatches the Boot Manager device path. Selector 3 invokes the Lenovo protocol member when available. Front Page publishes a different LoadFile device path and has its own Boot Manager child call. | `S56-BDS-UI-BRANCH`, BDS RVAs `0x2ba0b`, `0x2c642–0x2c698` |

`STATIC_VERIFIED` applies to the named code paths. The [executable evidence](../evidence/setup/paths-stage56.json) pairs each assertion with original PEs and checks. The [verification report](../verification/stage56-setup.json) gives module, PE offset, instruction-window and source byte hashes. Established identities, callsites and early-outs are searchable through the [settings lifecycle](setup/LIFECYCLE.md). Board dispatch order, effective PCD inputs, RAID form lifetime, the Create Array working buffer, and actual controller acceptance remain open. The current supported 14ASP9 configurations list one M.2 storage slot. AMD's public RAIDXpert2 guide describes broader families and releases. The model-specific browser policy and controller support still require device-specific evidence. [Lenovo PSREF](https://psref.lenovo.com/syspool/Sys/PDF/Yoga/Yoga_Pro_7_14ASP9/Yoga_Pro_7_14ASP9_Spec.pdf) · [AMD RAIDXpert2 User Guide 53987 rev. 3.12](https://drivers.amd.com/relnotes/amd-raidxpert2_user_guide_3.12.pdf)

The [UEFI 2.11 definition](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html#efi-hii-configuration-access-protocol) and [EDK II edk2-stable202508 header](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiConfigAccess.h) establish the member order and browser-action names. PSCN24WW itself establishes the selected members' behavior. A successful callback does not establish an accepted setting or controller request. The route rejection is scoped to the early Config Access instance. See the [Stage 57 review](setup/STAGE57_RAID_SELECTORS.md) for the separate RAID object and browser-buffer path.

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

### Checkpoint 2 verification and coverage

`OFFLINE_TESTED`. The unified suite passed 55 checks, with four documented skips and zero failures. Three original PEs ran the 191 bounded cases in four scopes. The new PBS scope contributes 53 cases for read shape, read status, synthetic sentinel behavior and default fields. The 44 selected original instruction windows cover eight paths, with original PE and byte hashes. The independent IFR replay and the unchanged Stage 55 native verifier reproduced the reference report byte-for-byte. [Unified result](../verification/stage56-suite.json) · [Native report](../verification/stage56-setup.json) · [Reproduced Stage 55 reference](../verification/stage55-setup.json)

Eight IFR records are linked to verified native field reads, and seven distinct PBS question records are linked to a verified whole-store copy and working defaults. The whole-store result supplies no per-field consumer count. One question has a scoped Config Access routing rejection and a scoped callback ignore. The current cases provide zero board-verified hardware applications, board incompatibility proofs or complete value-domain acceptance decisions. All 11 inherited and four new open records remain active. [Reproducible denominators](../COVERAGE.json) · [Open evidence](setup/UNKNOWN.md)

## Checkpoint 3 — inherited lifecycles and DXE consumers

The lifecycle query now resolves all 24 IFR records directly cited by Stage 55. It also projects the inherited AOD PBO navigation predicate and CBS SPL pair from their precise paths. Source IDs, original scopes and owner observations remain available. The query returns conditions and original form and store records alongside decision evidence. Reverse queries cover variable, declared field, PCD, consumer and module. [Lifecycle records](../evidence/setup/lifecycle.json) · [Query and candidate scanner](setup/LIFECYCLE.md)

```mermaid
flowchart TD
    A["AMD_PBS_SETUP"] --> B["DXE working copy"]
    C["Local fallback initializer"] --> B
    B --> D["GOP candidate ordering"]
    B --> E["Camera and audio decisions"]
    B --> F["WWAN and Lid hooks"]
    B --> G["Modern Standby context"]
    G --> H["Four ACPI tag patches"]
```

Each edge applies to the PEs, coordinates and conditions in the following table. The six native paths retain their own module SHA-256 and half-open instruction ranges. The source for the matching layout is the original AMD PBS declaration, `VS:decoded-main:d98929`.

| Original consumer | Verified field behavior | Evidence |
| --- | --- | --- |
| AMD graphics GOP configuration | `+0xce` equal to 1 with more than one candidate swaps the first and last entries of a local mode-index list. Count at most one or any other byte skips that swap. | `S56-PBS-EDP`, RVAs `0x7eb`, `[0xa07,0xa56)` |
| AMD CPM audio | `+0x43` is widened into a wake-on-voice callback context. `+0xe6` gates the separate USB audio submission on nonzero. The initializer writes fallback bytes `+0x33=1`, `+0x86=0`, `+0x43=1` and `+0xe6=0`. Its wrapper clears 255 for `+0x86` in a synthetic output fixture. The audited initializer supplies zero, and a successful stored-buffer copy bypasses the wrapper. | `S56-PBS-AUDIO`, RVAs `0x3e9`, `0x491`, `0x5bf`, `[0x635,0x86a)` |
| AMD CPM WWAN | An unsigned `+0xa5` of 0–2 permits submission to the CPM hook after the working copy and protocol prerequisites. 3–255 skip the submission. | `S56-PBS-WWAN`, RVAs `0x6d1`, `0x718`, `0x752` |
| AMD ISP camera | Read success followed by nonzero `+0xea` and nonzero uint16 `+0xeb` enters a register-operation block. The later event gate tests byte `+0xd3` for nonzero. Its callback re-reads the store and maps 1–11 to CAM1–CAM11. Zero and 12–255 produce a zero selector in that callback. | `S56-PBS-CAMERA`, RVAs `0x6fd`, `0x707`, `0x768`, `[0x7b8,0x8a0)` |
| AMD Dynamic Lid | A nonnegative read result and nonzero `+0xdf` allow two callback registration calls. An error or a zero input skips both on this route. | `S56-PBS-LID`, RVAs `[0x328,0x46a)` |
| AMD CPM Modern Standby | `+0xb8`, `+0x7e`, `+0xf5` and `+0xf6` become separate dwords in the hook context. The original callback maps them to the respective SLX4, NVD3, LOD3 and SDD3 tags. A matching tag, preceding byte `0x08` and nonzero dword allow a write of the low byte at tag +5. | `S56-PBS-D3COLD`, RVAs `0x10f2`, `[0x12c4,0x130a)`, `0x131c`, `0x142b` |

The grouped candidate scan covers all 47 declarations in the database. Its bounded Win64 pass resolves 11 direct callsites across six reader seeds and reports 28 candidate uses. One direct call has an unresolved argument shape. It surfaced the additional camera selector and the three D3 Cold fields. A manual trace bound the camera callback's different frame base and the four D3 Cold context words. GNU and LLVM checked original byte ranges, and Ghidra p-code exercised the original predicates and stores. Test branches stop before actual service calls and camera register transactions. [Candidate script](../scripts/setup_field_candidates.py) · [Original paths](../evidence/setup/paths-stage56.json) · [Replay](../verification/stage56-checkpoint3-setup.json)

An exact sweep of the 489 original PE files found the serialized Front Page root device path only in BDS and FrontPageDxe. The existing BDS reference is a classifier comparison. The CbmrApp file GUID occurred in CbmrApp itself. These results bound direct literal references in those PE files. Dynamically constructed paths, FV discovery, protocol-driven application dispatch and an authorized board root remain open. [Entry-point limits](setup/ENTRY_POINTS.md) · [Literal inventory](../verification/stage56-checkpoint3-setup.json)

### Current coverage

55 of the 2,339 IFR question records have at least one scoped semantic result and 2,284 are outside that set. The 43 records with a verified executable field read group into 38 distinct declared coordinates. Forty-four question records have an identified native consumer in a documented scope. Seven questions have a scoped whole-store read, and one has a verified attempt on a save route. One AOD navigation REF has a scoped visibility predicate. One RAID question has both a scoped routing rejection and a separate callback ignore. Complete value acceptance, reboot retention, actual later overwrite of a stored setting, application and board incompatibility remain unresolved in the measured scopes. [Deduplicated metrics](../COVERAGE.json)

The unified regression passed 55 checks, skipped four historical checks and had zero failures. Ghidra executed 426 bounded fixtures in ten scopes, including 235 new cases. The native comparison covered 68 original instruction windows. The tools and test evidence are in the [checkpoint tool report](../verification/stage56-checkpoint3-tools.json), [original-byte and p-code replay](../verification/stage56-checkpoint3-setup.json), and [unified result](../verification/stage56-checkpoint3-suite.json). The full Stage 55 independent IFR and native verification report reproduced byte-for-byte. Stage 56 continues with the open code and board edges in [the handoff](RESUME.md).

## Checkpoint 4 — PEI migration, Type-C policy and storage correction

| Scope | Verified decision | Original evidence |
| --- | --- | --- |
| Setup storage fallback | The output begins at caller `RSP+0x40`. The read is at `RSP+0x122`, so its offset is `0xe2`. It matches the SystemConfig GUID, coordinate and one-byte width of **Power Up In Standby Support**. The old `+0xa2` attribution is superseded. The lower reader accepts a nonnegative second service status and returns zero, so the outer exact-zero test is on the prefix helper status. | `S56-DELAY-RAID`, `Q:decoded-main:f09b67`, `FIELD:Setup:a2:1` |
| AMD PBS PEI working image | The Agesa, FCH and NBIO readers read the unsigned word at `+0x2f` after a nonnegative read. For a word below 248, overlay the default bytes over `[word, 248)` and bring the word to 248. A word of 248 or greater skips that overlay. A negative read initializes the temporary image through a separate branch. Each route then requests a local copy. | `S56-PBS-PEI-SHAPE`, loader RVAs `0x8df`, `0x78b1`, `0x11580` |
| USB Type-C Security | FCH consumes effective PBS byte `+0xbb`. Its local default is 15, including when migration replaces that byte. Effective 0 submits payload 1 to four DynamicEx tokens. Effective 1–2 submit payload 0. Effective 3–255 and negative loader status skip these writes. The subsequent policy builder projects two BOOL reads and the inverses of two UINT8 reads. | `S56-PBS-FCH-TYPEC`, FCH RVAs `[0x5dcc,0x5e58)`, `[0x1337,0x138b)` |
| PMF PEI device-support gate | Following both lookups, exact success with byte zero skips the table-add request. Positive warning, EFI error, and exact success with any nonzero byte reach the request. The PEIM clears EAX after that call. | `S56-PMF-PEI-GATE`, PEIM RVAs `[0x229,0x2cc)` |
| AOD PEI buffer validation | On the second read the returned size must be at least 44 and match the unsigned leading word. A nonnegative status is propagated on that path. Negative status, a short buffer, or a mismatching word produce `EFI_NOT_FOUND` and a null output. | `S56-AOD-PEI-SHAPE`, AodPei RVAs `[0x4a0,0x52a)` |

The Type-C tokens `0xfc040`, `0xfc050`, `0xfc041` and `0xfc051` belong to `d4d8435f-fffb-4acb-a04d-ff0fad677fe9`. The respective static defaults are 1, 0, 255 and 255 in both pinned PCD databases. FCH calls its publisher at `0x635` and the PCD-to-object builder at `0x656` in one routine. The writer's return value is unused by this caller. Board-specific routing, effective setter results and later controller state remain open. The [EDK II PI PCD header](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Ppi/PiPcd.h) describes the PPI slots. The original addresses and both database rows are replayed by the repository verifier.

The [p-code trace](setup/LIFECYCLE.md#raw-p-code-candidate-trace) follows byte provenance from explicit reader summaries in IA-32 and x86-64. It permits register and memory aliases, direct or resolved indirect calls, callee returns, and computed addresses when values resolve. Opaque writes invalidate tracked memory. Unresolved calls, addresses, scope exits and budgets are reported at their sites. Candidate events are kept separate from the original-instruction evidence. The PE survey differentiated named `Setup` from `SystemConfig`. Both the name and common GUID occurred in 52 PEs for the former and two for the latter. Co-occurrence scopes the next search. It does not establish common call operands.

The original-instruction fixtures exhaust all 256 input bytes under three statuses on each of the PMF and FCH branches. Additional AOD and PBS fixtures take boundary and error paths. Services and hardware are represented by scoped fixture inputs. The Board applicability and final runtime outcomes stay in the [open evidence](setup/UNKNOWN.md).

The replay records 2,217 bounded p-code fixtures in 14 scopes and 84 original instruction windows. Kuna independently matched 190 starts, widths and original bytes in the new flow scopes. The unified regression passed 56 checks and skipped four historical lanes. [Native replay](../verification/stage56-checkpoint4-setup.json) · [Tools](../verification/stage56-checkpoint4-tools.json) · [Unified results](../verification/stage56-checkpoint4-suite.json)

## Checkpoint 5 — ACPI delivery and network setup routes

| Scope | Verified boundary | Evidence |
| --- | --- | --- |
| Camera SSDT | The callback starts from its own device FV2, falls back to enumerated FV2 handles after a read failure, and compares the returned table's OEM ID. The original driver FFS has exactly 11 checksum-valid RAW SSDTs, CAM1 through CAM11. The callback can inspect indices 0 through 11. A selected, matching table reaches `InstallAcpiTable`. Nonnegative install status takes the local free branch. | `S56-CAMERA-SSDT`, `AmdIspCamera` RVAs `0x7b8`, `0x8ce`, `0x94e`, `0x994`, `0x9c8` |
| Modern Standby UPEP | CPM publishes slot `+0x420` with the original RAW SSDT provider. The caller selects the UPEP FFS without an OEM-ID filter. The provider checks mode and SSDT signature, passes its table cursor and the caller's context to the patch callback, and reaches `InstallAcpiTable` on the valid-buffer path. All four selected AML byte declarations start at `0x55`. The caller sets its once flag after the provider returns, including failure. | `S56-D3-UPEP`, provider RVAs `0x9b0`, `0x1ce8`, `0x20be`; client `0x1304` and `0x130a` |
| IPv4 Config Access | A matching routing header reaches two `ConfigToBlock` calls. The first must return `EFI_BUFFER_TOO_SMALL`; the second must be nonnegative before conversion and policy handling. After the configured-state gates, only byte `1` enters the DHCP setter. Other byte values reach the static path subject to address checks. | `S56-IP4-ROUTE`, `Ip4Dxe` RVAs `0xa128`, `0xa1af`, `0xa1db`, `0x9a38` |
| IPv6 Config Access | A matching routing header makes `RouteConfig` advance `Progress` and return success. This member does not consume the form fields. The independently registered callback is the next value-handling path. | `S56-IP6-ROUTE`, `Ip6Dxe` RVAs `0xedec`, `0xf881`, `0xf893` |
| HTTP Boot Config Access | A nonnegative conversion with an empty URI returns success without requesting an option. Otherwise exactly protocol byte `1` selects IPv6 and the route submits a description and URI. The option helper's status is discarded. The helper validates the scheme, attempts the `HTTP_BOOT_URI_LIST` write, and can publish a device path with `LoadFile` if its subsequent gates allow it. | `S56-HTTP-ROUTE`, `S56-HTTP-URI-LIST`, `HttpBootDxe` RVAs `0x37bc`, `0x388b`, `0x32fe`, `0x331f`, `0x3553` |

REA independently extracted the camera and UPEP FFS payloads. ACPICA disassembled each camera table separately because the alternatives declare the same namespace names. The UPEP AML confirms the four initial byte values; multiple text matches of `NVD3` and `SDD3` include references instead of the writable name declarations. The original code and extracted payloads establish use up to the native ACPI submission. Hardware enumeration, the install result on 14ASP9 and subsequent OS decisions are open. [Open evidence](setup/UNKNOWN.md#checkpoint-5)

The pinned EDK II comparison at `d46aa46c8361194521391aa581593e556c707c6e` covers `Ip4FormRouteConfig`, `Ip6FormRouteConfig` and `HttpBootFormRouteConfig`. IPv4 and IPv6 follow the scoped route structure in that comparison. The native HTTP route has a separate empty-URI test and an Insyde URI-list and child-handle path. A vendor source version is not inferred from those overlaps. [IPv4 source](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/NetworkPkg/Ip4Dxe/Ip4Config2Nv.c) · [IPv6 source](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/NetworkPkg/Ip6Dxe/Ip6ConfigNv.c) · [HTTP Boot source](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/NetworkPkg/HttpBootDxe/HttpBootConfig.c)

The unified replay passed 56 checks, skipped four historical checks and had no failures. Headless Ghidra executed 5,089 bounded fixtures across 20 scopes. Original-byte and GNU/LLVM checks covered 106 instruction windows across 24 Stage 56 paths. The query counts 69 questions with scoped evidence, 51 with a verified field read and 52 with an identified consumer. [Native replay](../verification/stage56-checkpoint5-setup.json) · [Independent cross-checks](../verification/stage56-checkpoint5-tools.json) · [Unified results](../verification/stage56-checkpoint5-suite.json) · [Current artifact checksums](../verification/stage56-checkpoint5-index.json)

## Checkpoint 6 — variable call discovery and new consumers

Original raw p-code was executed as bounded abstract states in 86 firmware modules. The argument pass produced 193 scoped call candidates and matched 39,866 Ghidra instruction boundaries against LLVM. Eight reviewed paths now tie PMF policy records, CPM UMA synchronization, PXE saved URI replay, and the H2O dialog Config Access route to original bytes. The main database has 215 questions with scoped lifecycle evidence, 189 field reads and 190 identified native consumers. [Native decisions](setup/STAGE56_BATCH6.md) · [Candidate report](../verification/stage56-variable-discovery.json)

GNU and LLVM checked 141 windows across 32 Stage 56 paths. The unified replay passed 56 checks with four historical skips and zero failures. Ghidra Headless executed 5,161 original-instruction fixtures in 24 scopes, and the suite derived eight synthetic provenance checks from the actual test run. The pinned Stage 55 checkout reproduced the reference report byte for byte. REA ran UEFI extraction, CLI and MCP PE inspection, and the Kuna provider. The Linux REA-managed Ghidra attempt stopped at the Unix socket bind. Headless, the unmodified REA seed adapter and independent decoders supplied the checked Ghidra results. [Native replay](../verification/stage56-checkpoint6-setup.json) · [Tools](../verification/stage56-checkpoint6-tools.json) · [Unified suite](../verification/stage56-checkpoint6-suite.json)

## Checkpoint 7 — Cloud Recovery and IPv6 callback

Three native producers in BdsDxe, BootManagerDxe and BootMaintDxe assemble the CbmrApp file GUID and check the browser setting `Setup +0x293`. BDS can reach the option writer and has a separate conditional LoadImage to StartImage fallback. IPv6 general Save consumes policy, DAD count and the interface ID in order. The native handler results and variable write result have separate lifecycles. The manual list routes are scoped to their current evidence. [Decision tables and original edges](setup/STAGE56_BATCH7.md) · [Replay](../verification/stage56-checkpoint7-setup.json)

## Checkpoint 8 — confirmation, IPv6 readback and AOD persistence

The native Cloud consent handoff, the IPv6 allocating reader and two AOD DXE field consumers extend the reviewed lifecycle records. The IPv6 variable identity is bound through its shared controller-derived name pointer. The AOD primary and optional snapshot writers use the same staged bytes. Actual service acceptance and reboot retention remain open. [Native decisions](setup/STAGE56_BATCH8.md) · [Unified replay](../verification/stage56-checkpoint8-suite.json)

## Checkpoint 9 — Front Page enrollment and SystemConfig mirrors

The shared BDS checkpoint now reaches the Front Page enrollment callback before the conditional browser package registration. The root display request remains open. In H2OFormBrowserDxe, the SystemConfig name and GUID identify eligible browser storage contexts for a length-bounded shadow copy. [Enrollment and mirror decisions](setup/STAGE56_BATCH9.md) · [Unified replay](../verification/stage56-checkpoint9-suite.json)

## Checkpoint 10 — CBS and USB4 policy

The CBS callback supplies five original AmdSetup bytes to separately typed USB4 policy writes. AmdUsb4Pei and AmdUsb4Dxe both read the pre-CM token. The independent PBS FCH path shares the two router tokens. The scheduler order and effective state on the board remain separate evidence needs. [Native decisions](setup/STAGE56_BATCH10.md) · [Verification](../verification/stage56-checkpoint10-setup.json)

## Checkpoint 11 — Cloud option title dispatch and removal

BDS reuses the original option title in the duplicate scan and selected-option launch dispatch. The exact title reaches the existing consent branch. The independent boot-option maintenance scan also matches the title, reads Setup +0x293 and can submit Boot and BootOrder changes through the original variable service. The supported board presentation and source of the selected launch request remain open. [Native decisions](setup/STAGE56_BATCH11.md) · [Unified replay](../verification/stage56-checkpoint11-suite.json)

## Checkpoint 12 — AOD SMM storage and working-profile replacement

AodSmm reads the primary store through the named SMM variable protocol and has a separate pair of original storage submissions. The apply callback can override the working VDDIO mode and DIMM fields after the submission boundary. Its descriptor source and the physical outcome remain open. [Native decisions](setup/STAGE56_BATCH12.md) · [Unified replay](../verification/stage56-checkpoint12-suite.json)

## Checkpoint 13 — ACPI installation and AOD APOB provenance

The original ACPI provider and two OEM header writers now link to the scoped SSDT submissions. The AOD SMM profile has a verified APOB HOB and record selection route. [Native decisions](setup/STAGE56_BATCH13.md)

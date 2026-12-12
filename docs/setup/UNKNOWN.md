# Stage 56 unresolved evidence

**Stage 57 follow-up.** The [RAID routing audit](STAGE57_RAID_ROUTING.md) identifies a name-only success path and traces cache selection to intermediate fields. U55-PERSIST, U55-DYNAMIC, U56-RAID-LEVEL and U56-RAID-GATES remain open. The next boundaries include 0x1e620, 0x20900 and the first readers of the prepared cache words.

[Stage 56](../STAGE56.md) · [Stage 55 baseline](../STAGE55.md) · [Machine-readable open findings](../../evidence/setup/unknowns.json)

| ID | Last verified decision | Missing input and next evidence |
| --- | --- | --- |
| `U55-DYNAMIC` | SetupUtilityApp 0x11aa hands the ordered list to H2O. H2O 0x5787 loops to parse the Device Manager child target chosen at 0x15e5c when its gates allow the REF switch. | Runtime enrollment/removal, actual result of the child selection policy, and a root Front Page producer on the board. A board observation or capture of the root and child handles would establish actual enrollment, selection and surviving page content. |
| `U55-HOTKEY` | MonitorKey 0x9ac maps matched EFI key data, BDS 0x225bd selects the bitmap action, and BDS service members +0x98 and +0xa0 append dynamic options; BDS 0x5084 and 0xec70 issue requests after a match. PlatformStage1Pei 0x3026 tests the EC status for the Novo HOB. | Registration of the board-specific EFI key options, physical PSEC24WW writer and indirect PrePostHotkey source. The documented F1 entry does not match the isolated bitmap row. Continue from the BDS option-list producer and bank-qualified writer to the sampled EC status. Correlate documented F1/F12/Novo test entries with board/Fn state and the menu actually displayed. |
| `U55-MFG` | The BDS checkpoint exists before SetupMenuService 0x1a4c updates status +4. The BootOrderSmm branch validates mailbox state and an internal object before protected writes. The Novo diagnostics selection resolves a distinct FV file. | Which authorized Lenovo tool/session or firmware event establishes engineering context; initial LBLDESP byte 0 and effective CrbItem/MfgMode values. Original eligible engineering caller or Lenovo documentation for this model and firmware, and an authorized record of its visible entry and state. |
| `U55-PERSIST` | SetupUtility 0x95c1 attempts persistence, preserves save status and later calls the EC USB policy helper with SystemConfig +0x222. AOD and PMF have distinct validation and cleanup branches. | Per-question Config Access defaults, shadow-to-runtime synchronization and policy-specific failure handling beyond the audited fields. Track the individual Config Access callback and consumer from each question, including cold-boot reader and error return. |
| `U55-PMF` | Board DXE 0xb43–0xb9d projects 16 records; the original CPM function 7 reads the request bytes and dispatches to an OEM method. The audited APX7 returns placeholder fields. | Installed OEM table, selected profile, EC fan index consumer and accepted PMF/SMU values. Match the installed CPMPMF/OEMPMF tables against original binary identities and find an actual writer to the physical fan policy. |
| `U55-AOD` | AodDxe 0xf591 assigns byte 4 from the effective capability word. AmdNbioDxe can return success without a mailbox result under bit 15. AmdSocFp8StxKrkPei 0x61c projects APOB group 7/type 0x17 instance 0 dword +0x34 into that PCD in PEI. | Whether DXE queried the mailbox on the reported boot, and the effective PEI HOB/SMU result, family data and AOD +0x1ac override. Board-scoped APOB record and PEI-to-DXE PCD handoff, with HOB and mailbox provenance correlated to a known boot, plus an observed live HII handle if available. |
| `U55-CBS` | CbsBasePeiSTX 0x1960 sends manual SPL through token 0x4f0ac; AmdNbioPei 0x8ee9 writes it to a staged table. +446 TjMax has verified defaults. The projected neighboring STT branch uses +438. | A checked executable read of dword +446 on the original packed configuration, and dynamic notification/boot ordering needed to determine the last PPT writer. Trace indirect CBS buffer copies to a checked TjMax read and a concrete hardware write. Derive dispatcher order from the original PEI path and the effective platform PPI branch. |
| `U55-PBS` | The original IFR binds Charger mode BYPASS to PBS byte 19. The traced USB charging and built-in battery setup paths use other storage or action IDs. | A checked reader of the PBS byte in PEI, DXE, ACPI or EC and its accepted on-board effect. A native load from the effective PBS object tied to a controller command or policy readback. |
| `U55-THERMAL` | NBIO 0x4e0e dispatches nonzero thermal limit independently of earlier power sends. PMF Linux v6.17 can send separate slider limits; APX7 returns placeholder fan fields. | Live values and acceptance, whether policy is overwritten, and exact EC producer/consumer for fan indices and charger state. A separate authorized board trace with active OS driver and applied CPU/skin/power limits, or original firmware evidence identifying accepted-response and override ordering. |
| `U55-HII` | H2O 0x1f1e1 parses the REF, checks its length and stores the target GUID and optional device-path token. 0x15b34 compares the primary GUID in exported forms before 0x5787 can reparse the destination. | Handling of other runtime-created extensions, vendor encodings and package contents, plus dynamic list changes made by specific Config Access callbacks. Verified original parser for the particular vendor format, exported data consumed by it, or a traced Config Access callback that changes a relevant package. |
| `U55-PROVIDERS` | BDS 0x31e2 publishes the exact internal boot service used by Front Page, and SetupUtility installs the descriptor with the initial no-list member zero. The selected SMM and EC gates are bounded. | Late assignment of the setup fallback member, root Front Page selection, pre-OS proprietary event sources and the banked EC writer for Novo. Trace the owning event/interface registration or state writer from the identified consumer, including boot-mode predicate and provider status. |

The machine-readable rows record the attempted methods and the read-only acquisition boundary individually. A normal observation of a documented boot menu or standard ACPI table can establish a specific live outcome. Pre-OS policy-variable provenance, transient HII state and mailbox arbitration still require original code or an authorized platform trace that can observe the relevant state. Stage 56's administrative closure resolved none of these rows. All rows retain their original identifiers and evidence for Stage 57.

## Stage 56 checkpoint updates

- `U55-DYNAMIC`, `U55-HOTKEY` and `U55-PROVIDERS` retain their original records. The BDS selector after late overrides dispatches Boot Manager rather than the Front Page root at the examined selector branch. The root Front Page producer remains open. See `S56-BDS-UI-BRANCH`.
- `U55-PERSIST` remains open. The early handler in `S56-RAID-CONFIG` rejects generic routing and acknowledges two actions for a synthetic 0x3416 input. The [Stage 57 package audit](STAGE57_RAID_SELECTORS.md) pairs that handler with File Explorer and locates a distinct RAID level calculation. Validation, persistence and controller acceptance remain open.
- `U56-RAID-GATES` tracks effective Setup/PCD sources and board dispatch through competing DEPEX producers. `U56-RAID-LEVEL` tracks the later browser-to-controller path and domain checks. [Evidence and required observations](../../evidence/setup/lifecycle.json)

- `U56-PBS-CONSUMERS` needs field-level consumers after the verified BDS 384-byte copy and fallback. `U56-APP-ENTRY` now needs board-level service dispatch and option persistence evidence. Both are described in the [open records](../../evidence/setup/lifecycle.json).

## Disagreements investigated

- Stage 8 validates 142 standalone string candidates. The Stage 55 wrapper walk finds a 9,536-byte string package inside the Broadcom generated array. Its language tag is x-UEFI, which the Stage 8 scanner rejects at the language-header predicate. The length and type agree with the enclosing sequence. Its individual strings are outside the Stage 8 count.
- Global IFR string-ID matching can join a FormSet to an unrelated package with the same IDs. The independent LongSoft decoder reproduced the opcode layout, while its candidate outputs for Boot Manager could title it with an unrelated device string. The database records ambiguity or links the known package from the registration operands. Independent layout agreement covers 19,025 opcode ranges.
- AMD PBS and AMD CBS appear in the longer profile and are excluded by its limited counterpart. The presence of the same standard class in RAIDXpert2, PMF, AOD and RAM Disk does not add them to those profile tables. DeviceManager's separate class-driven route has its own eligibility and registration prerequisites.
- An initial PEI reading treated BL as the zero from function entry and EBP as the first namespace pointer. The intervening pushes and register assignments load BL with 2 and EBP with the same AMD namespace used by NBIO. The corrected input register slices and GUID byte ranges are in the instruction audit.
- GNU prints some negative 64-bit RIP displacements as unsigned hexadecimal. Handling that representation recovered backward references in the Broadcom driver, including the last reviewed static FormSet registration. LLVM now agrees on all 2,600 selected xref instruction widths.
- The literal scan and the GNU/LLVM reported instruction lengths agree for the mapped candidates. Independent instruction-length agreement cannot turn preferred-VA operands in IA-32 code into proven pointer flow. Reviewed ranges require the separate data and call-path evidence.
- The historical Ghidra 8051 carry/borrow conflict and the contradictory telemetry paths retain their original scope. Stage 55 does not convert any of these into a verified 14ASP9 live fan reading.
- The H2O predicate compares the first parsed class GUID. The parser's separate primary GUID field rules out interpreting this as a search for a FormSet whose identity equals the setup class.
- A missing NBIO protocol and a returned NBIO error are different AOD branches. Original stack coordinates identify the cached dword and the point it is overwritten. Native PEI and DXE methods also differ in how they propagate mailbox response.
- REA/Kuna's automatic reference query missed the direct call at H2O RVA `0x129b`, even with a literal hit for `CrbItem`. The encoded call target and the independently decoded branch establish the edge. Ghidra's discovery of the AOD operation-6 handler was seeded from the original descriptor pointer.

- Unseeded Ghidra left MonitorKey's protocol getter at RVA `0x7dc` without a function. The installed function-pointer writes establish the entry, and the unchanged REA seed pre-script creates a decodable function there. The native REA/Ghidra provider still fails in its required Unix-socket bridge.
- The documented F1 user entry differs from the F1 result in the isolated original MonitorKey-to-BDS bitmap test. BDS also accepts a separate dynamic key facility. An observed setup screen would establish physical support for a key without establishing which input producer was used.
- The AOD, SetupUtility and RAIDXpert2 lookups of FormBrowser2 alone appeared to provide extra display call sites. Their reviewed +8 member is BrowserCallback, scoped to browser state exchange.
- Earlier descriptions paired SetupMenuService with the request field. The BDS constructor and the Lenovo callback's store at `0x1a4c` establish independent request and status fields.

### Checkpoint 3

| Open ID | Last verified | Missing evidence and acquisition |
| --- | --- | --- |
| `U56-PBS-DELIVERY` | Native graphics ordering, WWAN/audio/Lid branch preparation, camera re-read and Modern Standby tag patches. | Trace the remaining original table selections, protocol implementation outcomes and device-feature predicates. A known-boot read-only observation can corroborate installed table and device state after the offline trace. |
| `U56-PBS-CONSUMERS` | Six DXE paths consume their own working PBS buffers. The BDS copy and seven defaults retain separate evidence. | Trace remaining BDS, PPI, chipset, NVMe and USB4 uses with reviewed reader/transfer coordinates. |
| `U56-APP-ENTRY`, `U55-DYNAMIC` | CbmrApp rendering and Front Page provider remain verified. An exact sweep located only the expected PE literals. | Continue the original constructed-path and protocol producer paths. For supported board access, use Lenovo's documented setup and diagnostics behavior. An authorized model-specific root still needs source evidence. |
## Checkpoint 4

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U56-PBS-PEI-SHAPE` | Agesa, FCH and NBIO loaders branch on the working marker and request their final copy. | Trace the persist-side marker writer and the individual downstream fields after any default overlay. |
| `U56-FCH-TYPEC` | FCH dispatches four DynamicEx requests and later projects the read results into its object. | Join the consuming branches to board port presence, effective service results and final controller state. |
| `U56-AOD-PEI-SHAPE` | AodPei `0x518` publishes the pointer after the second-read size checks. | Trace the header's writer and the effective buffer requirements for each caller. |

## Checkpoint 5

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U56-CAMERA-LIVE` | `AmdIspCamera+0x9c8` submits the matching original CAM SSDT. | Selected FV handle, install result and sensor identity on 14ASP9. |
| `U56-UPEP-LIVE` | CPM `0x20be` submits UPEP; client `0x130a` sets the attempt flag after the provider call. | Effective board mode and final installed UPEP after cold boot and resume. |
| `U56-IP4-DELIVERY` | The installed route converts the 608-byte form and compares the DHCP byte precisely. | Static address, gateway and DNS validation and what the enabled NIC actually persists. |
| `U56-IP6-CALLBACK` | `RouteConfig` acknowledges matching requests; the installed callback begins at `0xf3fc`. | Which actions apply browser edits and the effective validation and save behavior. |
| `U56-HTTP-OPTIONS` | The helper attempts the URI-list write before optionally installing a LoadFile child. | Exact BDS rules for a selectable entry and the list-to-child path on a subsequent boot. |

## Checkpoint 6

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U56-HTTP-OPTIONS` | PxeDummyDxe Driver Binding Start can replay saved entries through a family gate and LoadFile child constructor. | Effective variable acceptance, enumerated interface and later BDS selection. |
| `U55-DYNAMIC`, `U55-HII` | Eight H2O dialog rows share the Config Access callback and register separate packages. A failed configuration can remove the current package. | Which supported entry presents each dialog and the effective state on the board. |
| `U55-PMF` | 138 question coordinates reach the scoped DXE `$AE0` working table logic. | Effective policy installation, later writers and the consumer or device response. |
| `U56-UMA-RETENTION` | CPM OEM DXE can change the working mode, size and automatic-level fields and request a full AmdSetup write. | Source of the chosen resource size, actual store result and next-boot UMA allocation. |

## Checkpoint 7

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U56-APP-ENTRY` | Three callers build the CBMR FV-file name. BDS attempts the boot option writes and has a separate conditional StartImage path. | Service word at `0x95d9`, option dispatch and supported visibility on this board. |
| `U56-IP6-CALLBACK` | General Save uses three separate consumers, advanced edit actions stage the lists, and SetData can attempt a generated variable write. | Complete advanced-list validation, startup readback, writer acceptance and network adapter behavior. |
| `U55-DYNAMIC` | Prior Front Page provider, classifier and downstream internal Device Manager association. | The request producer for the Front Page root. |

## Checkpoint 8

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U56-APP-ENTRY` | H2OFormBrowserDxe produces the key result used by BDS after its recovery confirmation. | Selection of the serialized Boot#### entry and actual 14ASP9 menu availability. |
| `U56-IP6-CALLBACK` | The writer and startup reader share the address-derived variable name. The original reader validates the serialized value. | Advanced-list save, later policy restoration for real interfaces and any observed reboot retention. |
| `U55-AOD`, `U56-AOD-PEI-SHAPE` | AodDxe publishes two new field reads and a conditional `AodSetupStxLast` write. | Source of the valid PEI header beyond the traced DXE paths, snapshot reader, SMM consumer and board policy. |

## Checkpoint 9

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U55-DYNAMIC`, `U55-HII` | BDS dispatches the checkpoint registered by FrontPageDxe, which can enroll and cache the HII handle. | The producer of the root LoadFile request, supported menu selection, and live HII presence. |
| `U55-PERSIST` | H2OFormBrowserDxe mirrors edited SystemConfig ranges only within peer descriptor bounds. | Per-field downstream firmware consumption and actual retention after the separate Setup save route. |

## Checkpoint 10

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U56-USB4-ORDER` | AmdSoc installs the PPI matching the CBS callback, five AmdSetup fields reach their PCD write decisions and both USB4 phases read the pre-CM token. FCH has separate writes to the two shared router tokens. | Native scheduling and actual final PCD values, transfer to later consumers and board acknowledgement. |

## Checkpoint 11

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U56-APP-ENTRY` | Exact Cloud title selects the BDS confirmation path from a supplied boot object. The separate maintenance path uses its own Setup +0x293 read and submits a Boot variable deletion request and a BootOrder write attempt. | The supported presentation context and producer of the selected object, service acceptance and the CbmrDriver and text renderer joins. |

## Checkpoint 12

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U55-AOD`, `U56-AOD-PEI-SHAPE`, `U55-PERSIST` | Named `AodSetupStx` SMM storage processing reaches a primary and a snapshot write. The post-submit callback can replace working memory profile fields. | Source and actual contents of the SMM profile descriptor, storage acceptance, a snapshot reader and the final hardware response. The local read minimum does not establish the input shape for every callback. |

## Checkpoint 13

| Record | Last verified | Missing evidence |
| --- | --- | --- |
| `U56-CAMERA-LIVE`, `U56-UPEP-LIVE` | Native ACPI provider consumes the table and contains a replacement checkpoint with two OEM header writers. | Actual callback sequence, final installed table contents and board behavior. |
| `U55-AOD` | AodSmm searches the original APOB GUID HOB and selects a profile descriptor by identifiers and instance. | Actual APOB contents, downstream consumers and hardware acceptance. |

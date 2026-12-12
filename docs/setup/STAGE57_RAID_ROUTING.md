# Stage 57 — What does a successful RAID form request establish?

**NEEDS_REVIEW · PSCN24WW.** The RAID instance can acknowledge a decoded name without applying a configuration block. The two callback-enabled Create Array links lead to a separate working-state path. It combines two cache policies, checks an inner result and continues with other calls even when that result is unsuccessful. The reviewed code establishes neither successful creation nor a supported setting on the laptop.

[Package identity and selectors](STAGE57_RAID_SELECTORS.md) · [Audit](../../scripts/verify_stage57_raid_routing.py) · [Window hashes and results](../../verification/stage57-raid-routing.json) · [Question annotations](../../evidence/setup/stage57/scope-reviews.json) · [REA input checks](STAGE57_REA_REPLAY.md)

## Evidence boundary

The x64 [RAIDXpert2 module](../../evidence/setup/modules.json) is `PE:decoded-main:e06440`, SHA-256 `7ecd71840f788b81d5b130243071da653b667fda66e2e01fef46639e52b6bde0`. All native addresses are PE RVAs. The half-open ranges in the audit have equal raw offsets. All question IDs here are local to `FS:decoded-main:e583c8`. Store offsets use the declared byte layout. G, P and V denote MyRCGuiConfig, MyRCPhysDisks and MyRCVirtDisks. S denotes the object loaded from 0x5a4a0, D its pointer at +0x390 and B its pointer at +0x398. These letters and roles are analytical names. The [Stage 56 fixture](../../evidence/setup/paths-stage56.json) exercised the other registration.

```mermaid
flowchart TD
    A["RAID object +0x30"] --> E["ExtractConfig 0x194f0"]
    A --> R["RouteConfig 0x197e8"]
    A --> C["Callback 0x19a40"]
    E -->|three prefixes| T["BlockToConfig request"]
    E -->|unmatched name| Z["Common success exit"]
    T --> Z
    R --> M{"Exact name match"}
    M -->|yes| Y["Acknowledgement"]
    M -->|no| N["Not found"]
    C --> F["Four cache fields in V"]
    C -->|two references, action zero| H["Prepare B and G"]
    F --> H
    H --> J["0xb020 checks inner AX"]
    J --> K["Caller continues at 0x1afe7"]
    K -.-> O["Controller outcome unresolved"]
```

## Two configuration members

At 0x1b53d–0x1b567 the table receives ExtractConfig, RouteConfig and Callback at object offsets +0x30, +0x38 and +0x40. The later lookup at 0x1b67c uses the Config Routing GUID at 0x51c00 and the destination at object +0x20. A negative result branches to 0x1b5f0. On ordinary callback entry, 0x19bb6–0x19bc3 recovers the enclosing object from the interface and saves it at 0x5a508. This static association leaves the runtime lifetime open.

| Operation and condition | Examined behavior | Evidence |
| --- | --- | --- |
| Extract with absent progress, results, request or required routing member | Invalid parameter. For a null request with valid outputs it clears progress. | [0x194f0,0x19576) |
| Recognized header tokens | The loop handles GUID, NAME and PATH. OFFSET and WIDTH lead to selection. The NAME helper converts groups of four hexadecimal digits to UTF-16 units. | [0x19576,0x196cc), [0x1970e,0x1975e), [0x11c94,0x11e1d) |
| Extract, decoded name matches the first 13 units of one of three names | Pass the original request, selected block, byte count, result and progress destinations to routing slot +0x18. | [0x196cc,0x1970e), [0x1975e,0x197cb), comparator 0x358d8 |
| Extract, common exit | The conversion return value is discarded. An unmatched decoded name can reach this same zero return without conversion. An unknown header token has a separate invalid-parameter path. | 0x19742, 0x1979d, 0x197c7, [0x197cb,0x197e5) |
| Route, missing input or progress, or no NAME token found | Invalid parameter. With valid pointers the handler first points progress to the input. | 0x1983a–0x19896, search at 0x357fc |
| Route, allocation fails | Out of resources at 0x198fc. The logged value at 0x198c2 differs from the returned status. | [0x19897,0x1990b) |
| Route, decoded name available | Five full comparisons at 0x35670. A match selects success. Otherwise the result is not found. No direct ConfigToBlock call is present in this body. | [0x1990b,0x19a3f) |

| Decoded name | Extract source slot | Bytes | Route exact match |
| --- | --- | ---: | --- |
| MyRCGuiConfig | 0x5a500 | 231 | yes |
| MyRCPhysDisks | 0x5a510 | 3,412 | yes |
| MyRCVirtDisks | 0x5a4e0 | 6,372 | yes |
| MyRCStrings | no branch | — | yes |
| MyRCDellModalFormData | no branch | — | yes |

The last two names are string references in this module. Their appearance does not add declarations to the [VarStore catalog](../../evidence/setup/varstores.json). The 138 synthetic name comparisons begin with decoded, terminated names. They cover prefixes, extensions and substitutions. They do not run the request parser or the routing service. A success status alone cannot answer whether the caller received a result or whether a configuration was saved.

## Create Array is three distinct links

The [questions](../../evidence/setup/questions.json) share prompt 179 but have different conditions. The local input names below correspond to 0x76 at G+0x4d, 0x79 at G+0x50, 0x6d at G+0x44 and 0x109 at V+3. The values used are the values in the tests, without assuming a browser normalizes the CheckBox at V+3. The common outer condition hides all three when 0x76 equals zero.

| Question and record | Additional suppression | Gray when | Target form | Callback flag |
| --- | --- | --- | --- | --- |
| 0x3411 · Q:decoded-main:e59b5b | 0x79 equals 1 | 0x6d equals 0 | 0x200 | 0x04 |
| 0x3415 · Q:decoded-main:e59dbe | V+3 equals 3 or 0x79 equals 1 | 0x6d equals 0 | 0x200 | 0x04 |
| 0x0009 · Q:decoded-main:e59de5 | V+3 equals 3 or 0x79 differs from 1 | 0x6d equals 0 | 0x215 | zero |

The [condition stack](../../evidence/setup/conditions.json) includes outer e59b29 and, for the latter two links, e59c77. The distinct local pairs are e59b4b/e59b53, e59dae/e59db6 and e59dd1/e59ddd. The dispatch at 0x19f3d bounds its index to 0–40. Exactly two of those 41 entries lead to 0x1af76 via 0x1b3e4 and 0x1b394. Both require action zero to continue past 0x1af7f. The third reference has no equivalent link established. The fixture compares the three references and two tag-size questions under 36 combinations of the four inputs. Its 180 results include 144 suppressed, 12 grayed and 24 passing the examined conditions. Passing these conditions does not prove presentation.

## Cache controls and the first status boundary

| Question | Entry | Actions 0 and 1 | Action 2 |
| --- | --- | --- | --- |
| 0x341f · tag size when 0x6d is zero | 0x19fd3 | Write V+14 | Read V+14 |
| 0x340f · tag size when 0x6d is nonzero | 0x1a023 | Write V+15 and mirror it to V+14 | Read V+15 |
| 0x341d · read policy | 0x1a168 | Write V+16 | Read V+16 |
| 0x341e · write policy | 0x1a18c | Write V+17 | Read V+17 |

Offsets in this table are decimal. Both tag questions also share the outer 0x76 and V+3 gates. Their values 1, 2 and 3 are labeled 64KB, 128KB and 256KB. Only 0x341f includes zero with a blank label. In the Create Array path, 0x1af9f reads **V+14** and 0x1afb1 writes its zero-extended value to B+0x24. The mirror explains why the other selector can supply this field. No conversion to a byte size is established here.

The helper at 0x17ef4 first clears B+0x26. It ORs in 8 for read value 2 and 4 for write value 4. The independently specified four-way decision table was checked against the decoded comparisons for all 65,536 byte pairs.

| Read policy | Write policy | Resulting word |
| --- | --- | ---: |
| No Cache (1) | No Cache (3) | 0 |
| Read Cache (2) | No Cache (3) | 8 |
| No Cache (1) | Write Back Cache (4) | 4 |
| Read Cache (2) | Write Back Cache (4) | 12 |

At 0x17f7e G+0x44 receives the low byte returned by 0x13044. If the zero-extended low byte returned by 0x9a6c is at least the dword S+0x338, it clears G+0x44. A zero result leads to resetting additional V fields. This links a native update back to question 0x6d. The timing of reevaluation on the live browser remains open.

At 0x1afe2 the code calls 0xb020 with the address of a local word. That helper calls 0x1edf4 at 0xb04b and compares AX with 1. A different value leads to an EFI device error at 0xb07a. The caller proceeds directly to 0x24e1c, then 0x120e8 and the refresh path at 0x19f75. The return from 0xb020 is not tested at that call site. The following helper checks S+0x31c, a result from 0x221e4 and conditionally a result from 0x23d30 before further work. This sequence does not establish the state of any disks.

At 0x1ee32 the first D+8 word is compared with 0x1bfd. Equality leads to 0x1e620 and a separate exit. This is also the value computed at 0x179e0 for the [internal level 15 case](STAGE57_RAID_SELECTORS.md). The latter calculation sets V+3 to 3, which occurs in the form conditions. This identifies a potential consumer. No observed execution ties the producer, a subsequent callback and this branch together. The dispatch comparison for 0x3450 at 0x1a360 is a consumer of the incoming ID. Its origin remains unresolved.

## Limits and next checks

The [audit](../../scripts/verify_stage57_raid_routing.py) compares 1,098 instruction boundaries across 24 windows with GNU and LLVM, including 35 direct call checks. It counts 192 overlapping starts with the previous selectors report, 906 additional starts and 2,700 distinct starts in the union. These counts measure inspected instructions. No recovery status or lifecycle count changes. Sixteen [mutations](../../tests/test_stage57_raid_routing.py) check rejection. The 3,072 transfer cases interpret only four short memory-transfer paths for actions 0–2 using distinct synthetic cells. The mask and name comparisons use decoded constants and verified branch sites. They do not emulate complete callbacks.

Keep U55-DYNAMIC, U55-PERSIST, U56-RAID-GATES and U56-RAID-LEVEL open. Follow the distinct inner exits at 0x1e620 and 0x20900, then identify the first actual readers of B+0x24 and B+0x26. Check how 0x13044 and 0x9a6c feed 0x6d, and find any dynamic producer of 0x3450. Preserve the distinction between call status, browser refresh and controller outcome.

[Reproduction](STAGE57_REA_REPLAY.md) · [UEFI 2.11 chapter 35](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html) · EDK II pinned [Config Access](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiConfigAccess.h), [Config Routing](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiConfigRouting.h) and [IFR header](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Uefi/UefiInternalFormRepresentation.h). The headers supply interface names and flags. All device-specific findings above depend on the pinned PE.

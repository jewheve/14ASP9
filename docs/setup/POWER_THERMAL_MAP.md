# Power, thermal, fan and charger policy

[Stage 55](../STAGE55.md) · [Reviewed paths](../../evidence/setup/paths.json) · [Instruction audits](../../verification/stage55-setup.json)

## AOD and AMD NBIO

```mermaid
flowchart TD
    IFR["Thermal Throttle Limit question"] --> VAR["AodSetupStx"]
    VAR --> PEI["AodPei conditional reader"]
    PEI --> PCD["DynamicEx PCD 0x41284"]
    PCD --> NBIO["AmdNbioPei"]
    NBIO --> SMU["SMU message 0x19"]
    SMU -. "Runtime response unknown" .-> HW["SoC thermal policy"]
```

| Decision | Static evidence | Consequence |
| --- | --- | --- |
| AOD page reference | `C:decoded-main:df310b` suppresses the PBO link unless question 171 is 1. Question 171 is unlabelled and maps to AOD byte 4. DXE derives it from bit 1 of the effective NBIO capability word. | The owner read 1 on their device. The reporting phase and live SMU response remain unobserved. |
| AOD thermal limit visibility | `C:decoded-main:df4f92` suppresses the limit unless PBO question 116 is 2 and control question 130 is 1. | The metadata does not imply this FormSet is presented on the normal browser route. |
| AOD PEI writer | `S55-AOD-PCD`. In RVA `[0x1117,0x1149)`, PEI compares AOD byte 148 to two and byte 186 to one, then zero-extends byte 187 into a PI PCD Set32 call at `0x113d`. | This agrees with the IFR predicate. The writer uses BL, which is explicitly loaded with 2 at RVA 0xdf8. Physical effect still depends on the later nonzero command branch and SMU acceptance. |
| NBIO applies nonzero PCD | `S55-NBIO-SMU`. Reads in RVA `[0x49be,0x49e6)` and the later stack-backed payload in `[0x4de7,0x4e16)`. The helper at `0x87cb` fills a six-dword argument buffer and passes command `0x19` into the SMU mailbox path. | A zero cannot enter this specific nonzero-send branch. No physical temperature or SMU acknowledgment has been measured. |
| CBS Thermal Control and TjMax | `S55-CBS-THERMAL-DEFAULTS` tracks CBS bytes 445/446 in three default producers. The inline NBIO `0x4f324` condition instead consumes System Temperature Tracking from CBS byte 438 under STAPM control. | The TjMax hardware consumer and arbitration against AOD's command remain unresolved. |

The PCD ABI is anchored by PI PCD PPI GUID and the IA-32 `Set32` and `Get32` slots. The [EDK II PPI definition](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Ppi/PiPcd.h) and the two original v7 PCD maps corroborate the types. Only the specific AMD namespace and token have a verified link here.

## Capability source and fallback

```mermaid
flowchart TD
    P["PEI AOD query"] --> G["GUID HOB capability word"]
    G --> D["DXE reads HOB"]
    D --> Q{"DXE NBIO protocol available"}
    Q -->|"Yes"| S["SMU query and returned mask"]
    Q -->|"No"| C["Cached capability word"]
    S --> A["Store projection or removal"]
    C --> A
```

`S55-AOD-PEI-CAPABILITY` resolves the PEI PPI and HOB publication. The 786-byte HOB and the 800-byte setup VarStore share GUID `5ed15dc0-edef-4161-9151-6014c4cc630c`. The HOB's relevant field is a dword at offset `0x30e`. In DXE, AOD reads it at RVA `0xf3ee`, attempts the NBIO protocol's `+0x18` method, and maps bit 1 to setup data byte `0x04` at RVA `0xf591`. The DXE method resolves the target and sends the six-dword mailbox query. DynamicEx bit 15 in token `0x27008` can short-circuit that DXE method with success and leave AOD's initialized first reply dword at zero. An unavailable protocol retains the cached HOB word. A negative query status, a zero effective word, or a failed HOB writeback follow the respective audited error branches. AOD capability query `0x5e` and the conditional thermal-limit send `0x19` have separate inputs, return paths and purposes. `S55-AOD-CAPABILITY`, `S55-AOD-NBIO-QUERY`, `S55-NBIO-SMU`

The source of the policy gate is also bounded. AmdSocFp8StxKrkPei finds GUID HOB `30b174f3-7712-4cca-bd13-d0b8a8801997`, checks the APOB signature, version and length, and scans for the group 7/type `0x17` record. Helper `0x13b1` accepts exactly one instance-0 match. When successful, the SoC module loads the record's dword at `+0x34` and sets AMD token `0x27008` at `0x61c`. A missing or rejected record skips this projection. Both pinned v7 PCD databases default that UINT32 to zero. Bit 14 gates the PEI table branch and bit 15 gates the DXE NBIO capability query. The effective APOB record and PEI-to-DXE transfer of this value remain open. `S55-AOD-NBIO-QUERY`

## CBS/AOD power interaction

| CBS field | Verified consumer or transition |
| --- | --- |
| SmartShift Control and Enable | Manual control (byte 556 = 1) enables projection. Byte 557 updates DynamicEx `0x4f001` unless Auto (15). NBIO reads the same namespace in PEI and DXE. |
| APU-only sPPT | Byte 558 dword → `0xa6021` → NBIO PEI message `0x23` when the token is nonzero. |
| Sustained, Fast and Slow PPT limits | Dwords at 562, 566 and 570 → `0x4f34c`, `0x4f34d`, `0x4f34e` → NBIO PEI messages `0x14`, `0x15`, `0x16` from effective nonzero values. |
| AOD dependency and order | One AOD path writes the same CBS `0x4f34c` token. Later in the audited NBIO PEI routine, nonzero AOD token `0x41280` causes another `0x15` and `0x16` pair, after the earlier SmartShift PPT branches. Both later sends use the same staged value in that block. |

### PEI ordering and independent limits

```mermaid
flowchart TD
    SOC["SoC PPI installation"] --> CBS["CBS dispatch notification"]
    CBS --> PCD["Shared PPT PCDs"]
    N["NBIO early PPI"] --> AOD["AOD callback"]
    AOD --> PCD
    N --> CCX["CCX DEPEX and PPI"]
    CCX --> LATE["NBIO late callback"]
    PCD --> LATE
    LATE --> SMU["PPT and thermal commands"]
```

| Stage | Verified transition | Decision boundary |
| --- | --- | --- |
| CBS writer | CbsBasePeiSTX `0x399` conditionally registers a dispatch notification (`0x80000040`). The SoC PEIM publishes its PPI at `0x57d`. The callback `0x801` normalizes its config and projects SmartShift and PPT inputs through `0x125e` and `0x649`. | A dispatch notification depends on the PEI dispatcher and the store/HOB branches. |
| AOD writer | After the CPUID family decision, AodPei attaches callback notification (`0x80000020`) to the PPI published by NBIO at `0x265c` or `0x2855`, depending on the active initialization path. Callback `0x3f9` runs operation 5 before operation 4 on the audited family projection. The internal byte at `+0x1ac` can select a later fixed-value write to all three shared PPT tokens within the AOD invocation. | Current static evidence does not assign the live `+0x1ac` value or a CBS versus AOD last writer across actual boot modes. |
| NBIO late consumer | NBIO registers a callback at `0x51a0` for the CCX PPI. The CCX PEIM's DEPEX includes the early NBIO PPI and it installs its own marker at `0x1376`. The later NBIO callback `0x42fc` reads shared PCDs, conditionally sends the CBS projection, may send the later AOD Fast/Slow group, and independently sends thermal command `0x19` for a nonzero thermal token. | This proves a partial order and separate nonzero branches on eligible paths. The effective values, SMU acceptance and precedence after initialization remain open. |
| CBS SPL and STT | Manual SPL at CBS `+419` projects the dword at `+420` through `0x4f0ac`. NBIO inserts it at `+4` in a `0x21c`-byte table when nonzero, under the bit-14 policy and allocation checks. NBIO submits the table address at `0x506c`. CBS STT feeds another conditional portion of this policy through `0x4f324`. | CBS TjMax at `+446` is a separate dword. No executable transfer of that field to either consumer has been established. |

The native PeiCore installs or registers flag-`0x20` notifications and matches them inline at `0x364c`. It queues flag-`0x40` notifications and drains them through `0x35e7`, including immediately after ordinary PEIM invocation at `0x3012`. If CBS has registered before the SoC marker's dispatch drain, that path can project CBS before a later NBIO invocation. If CBS registers later, it is handled at a subsequent dispatcher drain, whereas an already registered AOD callback can run during NBIO's InstallPpi call. The audited AMD FV a priori list at `FFS:amd-pei:78` contains neither writer nor the NBIO/CCX consumers. DEPEX eligibility and early platform state still determine the executed order.

`STATIC_VERIFIED`. The original PEI sequence can issue custom power commands and a thermal command in one invocation before any OS runs. This answers whether both branches can execute together and whether that dispatch requires OS polling. It leaves enforcement and arbitration among firmware, the SMU and later policy unresolved. `S55-PEI-POWER-SCHEDULE`, `S55-CBS-SPL-TABLE`, `S55-CBS-AOD-PPT-ORDER`, `S55-NBIO-SMU`. The distinction between callback and dispatch notification also follows the [pinned EDK II PPI implementation](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdeModulePkg/Core/Pei/Ppi/Ppi.c).

## PMF, firmware events and Lenovo EC

```mermaid
flowchart TD
    P["PmfSetupVar"] --> PEI["PMF board PEIM"]
    PEI --> AE["AMD CPM policy table"]
    P --> DXE["PMF board DXE"]
    AE --> DXE
    DXE --> AML["CPMPMF and OEMPMF"]
    AML -. "Hardware and OS coordination open" .-> EC["Lenovo EC and AMD policy"]
```

| Policy | Verified path | Remaining limit |
| --- | --- | --- |
| PMF support and publication | `AmdCpmPmfBoardPeim` attempts the exact 341-byte EFI store. A successful zero-byte-0 read skips adding the static `$AE0` record. Other analyzed prerequisites still apply. | No live variable or PPI publication capture. |
| Heartbeat and PPT time constant | Board DXE copies the heartbeat dword and conditionally sets the PPT time constant in `$AE0`. `S55-PMF-APPLY`, AmdCpmPmfBoardDxe RVA `0x9e4–0x9f6`. | Table consumption and policy arbitration on live hardware remain unresolved. |
| Fan, PPT, and STT tuples | After the byte-37 gate, DXE writes 16 records of 22 bytes, including dword arrays starting at offsets 54, 118, 182 and 246, plus the related skin-temperature bytes. Module RVA `[0xb43,0xb9d)`. | Fan Table Index is a profile reference. A verified physical fan curve, units mapping, and EC application remain open. |
| OEM PMF and ACPI | Board DXE registers a ReadyToBoot event and conditionally installs OEMPMF via the AMD CPM protocol. Stage 14 established the separate `OPM7` → `APX7` rewrite and tested original AML in a synthetic namespace. | The scoped simulated RPM slot was `0xffffffff`. Table presence does not prove usable live telemetry. [Stage 14](../STAGE14.md) |
| Lenovo diagnostic, WMI and EC | Stage 12 verified a bounded RPM decoder, Stage 13 found the diagnostic version-format gate rejected the pinned PSCN24WW string, and Stage 16 found no RPM object in the four tested Other Mode WMI read requests. Stages 17–19 verify embedded EC reply formation and counter conversion in bounded scopes. | No demonstrated end-to-end live RPM path or physical fan channel calibration. [Stage 12](../STAGE12.md), [Stage 13](../STAGE13.md), [Stage 16](../STAGE16.md), [Stage 17](../STAGE17.md), [Stage 18](../STAGE18.md), [Stage 19](../STAGE19.md) |
| Remaining STAPM, STT and charger behavior | The CBS System Temperature Tracking bit reaches NBIO. PMF projects skin and power values separately. PBS and SetupUtility expose distinct charger and battery controls. | Physical STT, remaining STAPM fields, board fan curves, and Lenovo charger/EC acceptance and ordering remain unresolved. |

### Fan application and setup battery controls

| Endpoint | Verified source and effect | Evidence still needed |
| --- | --- | --- |
| PMF fan and OEM AML | Original PMF DXE projects Fan Table Index into the `$AE0` records. CPM function 7 takes the request flag at byte 2 and an index dword at byte 3. The installed rewrite can route `OPM7` to OEM `APX7`. In the audited original AML, `APX7` emits trace writes and returns all-ones fields for index and RPM. The scoped acpiexec fixtures reproduced the synthetic response. | An installed table and original EC consumer that translate an index into a physical fan curve. `S55-FAN-POLICY-ACPI` |
| Linux PMF reference | Linux v6.17 `apmf_update_fan_idx` constructs the ACPI request. The static slider policy `amd_pmf_update_slider` can send SPL, PPT and STT through the Linux driver. | Driver selection on 14ASP9 and arbitration with PEI commands or Lenovo policy. [Linux v6.17 ACPI source](https://github.com/torvalds/linux/blob/v6.17/drivers/platform/x86/amd/pmf/acpi.c) · [Slider source](https://github.com/torvalds/linux/blob/v6.17/drivers/platform/x86/amd/pmf/sps.c) |
| Charge in Battery Mode | The exact SetupUtility question enables charging attached USB devices while the computer is hibernating or powered off on battery. The save path loads SystemConfig `+0x222` at `0x96d5`. Under the EC board gate, the helper merges a policy bit with the previous value, retries and has a fallback. Its result is separate from the retained save status. | EC application of this policy inside PSEC24WW and live presence/power state. `S55-EC-SETUP-POLICY` |
| Disable Built-in battery | Config Access matches the action, asks for confirmation, and conditionally attempts the EC operation using the same board gate. It requests shutdown after the EC branch even if that branch was skipped or its fallback returned an error. Cancel leaves this path before either effect. | Physical response and restoration mechanism are outside the observed firmware path. `S55-EC-SETUP-POLICY` |
| PBS charger BYPASS | The PBS IFR and field binding establish storage for this separate setting. | The hardware consumer and charger-controller acceptance are open. `U55-PBS` |

Same-named thresholds in AOD, CBS and PMF are distinct data objects. PMF skin temperature is a platform policy input. AOD and CBS each represent their own junction or throttling-related settings. These may interact, but applying a minimum, overriding one with the other, or assuming the firmware's command is accepted would exceed the observed evidence.

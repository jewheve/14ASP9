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
| AOD page reference | `C:decoded-main:df310b` suppresses the PBO link unless question 171 is 1. Question 171 is unlabelled and maps to AOD byte 4. | The source of the flag and shipping value remain unresolved. |
| AOD thermal limit visibility | `C:decoded-main:df4f92` suppresses the limit unless PBO question 116 is 2 and control question 130 is 1. | The metadata does not imply this FormSet is presented on the normal browser route. |
| AOD PEI writer | `S55-AOD-PCD`. In RVA `[0x1117,0x1149)`, PEI compares AOD byte 148 to two and byte 186 to one, then zero-extends byte 187 into a PI PCD Set32 call at `0x113d`. | This agrees with the IFR predicate. The writer uses BL, which is explicitly loaded with 2 at RVA 0xdf8. Physical effect still depends on the later nonzero command branch and SMU acceptance. |
| NBIO applies nonzero PCD | `S55-NBIO-SMU`. Reads in RVA `[0x49be,0x49e6)` and the later stack-backed payload in `[0x4de7,0x4e16)`. The helper at `0x87cb` fills a six-dword argument buffer and passes command `0x19` into the SMU mailbox path. | A zero cannot enter this specific nonzero-send branch. No physical temperature or SMU acknowledgment has been measured. |
| CBS thermal default | `S55-CBS-THERMAL-DEFAULTS` tracks the CBS Thermal Control/TjMax zero initialization in three images. | No proven precedence over the AOD PCD path. |

The PCD ABI is anchored by PI PCD PPI GUID and the IA-32 `Set32` and `Get32` slots. The [EDK II PPI definition](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Ppi/PiPcd.h) and the two original v7 PCD maps corroborate the types. Only the specific AMD namespace and token have a verified link here.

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
| PPT, STAPM, STT, SmartShift and charger | CBS question records provide the respective controls and ranges. PBS and SetupUtility expose separate charger or battery controls. | Source ordering across CBS/PBS, PMF, SMU, Lenovo EC and OS power profiles is unresolved. |

Same-named thresholds in AOD, CBS and PMF are distinct data objects. PMF skin temperature is a platform policy input. AOD and CBS each represent their own junction or throttling-related settings. These may interact, but applying a minimum, overriding one with the other, or assuming the firmware's command is accepted would exceed the observed evidence.

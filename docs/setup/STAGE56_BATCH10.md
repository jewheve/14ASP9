# Stage 56 checkpoint 10 — CBS to USB4 policy and competing PCD writes

Five original AmdSetup fields reach native CBS PEI projections. The pre-OS connection-manager Boolean also reaches two separately verified USB4 module readers. The two router-enable tokens have another writer in the existing FCH PBS path. [Native ranges](../../evidence/setup/paths-stage56.json) · [Offline replay](../../verification/stage56-checkpoint10-setup.json)

## Producer and field origin

The Stage 55 SmartShift and power-scheduling records traced the shared CBS staging entry and its SoC trigger. This checkpoint follows the additional USB4 fields through that same entry and separately binds the two native variable calls. [Stage 55 CBS scheduling](POWER_THERMAL_MAP.md)

CbsBasePeiSTX registers a dispatch notification for GUID `60db76a0-5d55-47bb-970f-34d8d0be369e`. Its original descriptor at RVA `0x2080` binds that GUID to callback `0x801`. AmdSocFp8StxKrkPei submits the matching installed PPI at `0x57d`. The CBS entry separately attempts the PPI publication that can satisfy a FchHuangshanPei DEPEX term. PEI dispatch notifications and module dispatch are separate events.

| Staging path in CbsBasePeiSTX | Original decision |
| --- | --- |
| Named HOB found | Copy the original 1,648-byte buffer to the callback's working storage. |
| HOB lookup fails and ReadOnlyVariable2 is available | Use the pinned `AmdSetup` name and GUID at `0x416` and `0x43e`. The first request must report EFI_BUFFER_TOO_SMALL and size `0x670`. The second request proceeds to header checking on a nonnegative result. |
| Original data cannot be used as-is | Initialize the working defaults or take the header-migration branch. The initializer sets all five reviewed USB4 bytes to the Auto sentinel `0x0f`. |
| Staging returns to the callback | The exact working buffer address reaches `0x125e` at `0x87c`. The writer uses it directly as the base for the five field loads. |

The broad variable scanner reported the two candidate calls. Their name, GUID, service type, argument layout and working storage are now exposed as structured reviewed call sites for the USB4 route.

## Five original decision paths

All five use the PEI PI PCD SetBool slot with namespace `d4d8435f-fffb-4acb-a04d-ff0fad677fe9`. The scoped writer forwards the input byte. It proceeds without checking the SetBool status. The default column is the stored PCD database value verified in both original phase databases.

| IFR field | AmdSetup byte | PCD | Original writer branch | Static default |
| --- | --- | --- | --- | --- |
| USB4 pre-CM Enable | `+0x192` | `0xb40000` | Auto skips. Explicit 0 and 1 and other bytes except 15 reach the setter. | 1 |
| RT0 Router Enable | `+0x193` | `0xfc040` | Auto skips. Every other byte reaches the setter. | 1 |
| RT0 PCIe Tunnel | `+0x194` | `0xfc043` | Requires the RT0 source value exactly 1 and a non-Auto tunnel value. | 1 |
| RT1 Router Enable | `+0x195` | `0xfc050` | Auto skips. Every other byte reaches the setter. | 0 |
| RT1 PCIe Tunnel | `+0x196` | `0xfc053` | Requires the RT1 source value exactly 1 and a non-Auto tunnel value. | 1 |

The independent FchHuangshanPei `AMD_PBS_SETUP +0xbb` path also writes `0xfc040` and `0xfc050` under the same namespace when its own predicate applies. Its entry path calls the writer at `0x635` before the policy builder at `0x656`, where it can read both. The native instructions establish both writers and the FCH reader. The earlier local research summary describes an ordinary route with CBS preceding the FCH override. Its underlying scheduling fixture is absent from the starting main tree. That observation has a narrower evidentiary scope than the native writer and reader joins here. The original board sequence and final values still depend on scheduler order, accepted writes and later overrides. [Earlier PBS projection](../STAGE56.md#checkpoint-4--pei-migration-type-c-policy-and-storage-correction) · [Type and default checks](../../verification/stage56-checkpoint10-setup.json)

```mermaid
flowchart TD
    cbs["CBS AmdSetup fields"] --> usb4["Pre-CM PCD"]
    cbs --> router["Router enable PCDs"]
    pbs["FCH PBS USB Type-C Security"] --> router
    router --> fch["FCH policy builder"]
    usb4 --> entry["USB4 PEI and DXE reads"]
```

## Consumer boundaries and continuation

AmdUsb4Pei queries `0xb40000` at `0x3e5` and selects separate status branches. A local call has already occurred at `0x3a9`. In DXE, `0x39e` reads the same namespace and token. On a nonzero result, the entry function reads the separate `0xb40003` UINT32 token, applies the delay and calls USB4 helpers `0x1a10` and `0x28cc`. The earlier initialization at `0x388` precedes the Boolean gate. The report records a static DXE delay value of 1. The reader branches and raw PCD defaults do not establish transport acceptance or live hardware effects.

Continue from AmdSocFp8StxKrkPei `0x57d`, CbsBasePeiSTX notification `0x801` and the two FCH writer branches. Compare the normal dispatch order and phase transfer before resolving handoff or overwrite claims. Follow the USB4 DXE helper calls beyond their current entry. The next original boundaries include the protocol publication at `0x2906` and the ReadyToBoot-group request at `0x2955` in `0x28cc`. Identify which route selects each supported board adapter. The lifecycle query for `Q:decoded-main:1ae511f` follows the pre-CM field. Token lookup follows the explicit per-field relation so that a router token query returns the corresponding AmdSetup field and the separately verified PBS selector. [Open ordering record](../../evidence/setup/lifecycle.json) · [Unified replay](../../verification/stage56-checkpoint10-suite.json)

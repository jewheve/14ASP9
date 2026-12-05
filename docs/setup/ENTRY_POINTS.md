# BIOS setup entry points

[Stage 55](../STAGE55.md) · [Reviewed path records](../../evidence/setup/paths.json)

## Call graph for the firmware-volume application route

```mermaid
flowchart TD
    B["BdsDxe"] --> FV["FV2 file lookup"]
    FV --> LI["LoadImage and StartImage"]
    LI --> A["SetupUtilityApp"]
    A --> HDL["HII handle selection"]
    HDL --> SF["FormBrowser2 SendForm"]
    A -. "Alternate branch" .-> OEM["Vendor protocol member"]
```

| Route | Original execution evidence | Support scope |
| --- | --- | --- |
| BDS → SetupUtilityApp | FV2 lookup tests the exact SetupUtilityApp FFS GUID. LoadImage at RVA `0x1d5bf` and StartImage at `0x1d61c` follow success. `S55-BDS-APP` | Static internal entry. Actual hotkey selection unresolved. |
| SetupUtilityApp → browser | Locates HII database and a list of handles. The valid-list route calls the first FormBrowser2 slot at `0x11aa` with form ID 1. A no-list case uses the vendor protocol path at `0x1343`. `S55-APP-SENDFORM` | Internal entry with context-dependent prerequisites. |
| Front Page and Device Manager | The LoadFile tables point to Front Page RVA `0x1eb8` and Device Manager RVA `0x14dc`. Front Page checks cached HII. Device Manager requires FormBrowser2 and a constructed menu and can apply its class filter. Both can call SendForm before returning Not Found. `S55-LOADFILE-HANDLERS`, `S55-FRONT`, `S55-DEVICE` | Firmware-internal handles exist on the executed installation paths. `O55-NO-BOOT-ENTRIES` records the owner's separate `efibootmgr` observation. |
| Boot Maintenance Manager and File Explorer | Separate form-package handles use shared package support and different form arrays. `S55-BOOTMAINT` | Registration and main form ownership are static. Complete callback and selection paths remain open. |
| Lenovo Novo Menu | `L05DxeServiceBody` installs the Lenovo protocol, collects a selected question ID via Config Access, and returns it to BDS as an index. BDS dispatches the setup selection to its FV loader and the diagnostics selection through the protocol's second member. `S55-NOVO-SELECTION`, `S55-NOVO-BDS` | Firmware-side dispatch is established. Physical trigger and complete pre-entry board policy remain open. |
| OS firmware-UI request | BDS publishes `OsIndicationsSupported = 0x7f`. It reads both eight-byte global variables, tests bit 0 of their intersection, attempts to clear the request, and calls the SetupUtilityApp FV loader. Bit 2 has a separate capsule path. `S55-BDS-FWUI`, `S55-BDS-OS` | Standard firmware-UI request with a static PSCN24WW implementation. Live acceptance has not been observed. |
| Diagnostics and maintenance | Novo/BDS passes the exact `UefiDiagnosticsApp` GUID to the Lenovo protocol. Its implementation finds the FV file, builds a file device path, and calls LoadImage before submitting a boot option. Independently, `BiosSelfHealingSmm` reads `MfgMode`. `S55-NOVO-BDS`, `S55-SMM-MODES` | Launch and authorization on the owner device remain unobserved. A supported all-interfaces engineering entry remains open. |

## Novo selection and BDS

```mermaid
flowchart TD
    T["BDS policy selects Novo"] --> N["Lenovo protocol builds HII menu"]
    N --> F["FormBrowser2 and Config Access"]
    F --> S{"BDS receives selection"}
    S --> A["SetupUtilityApp FV loader"]
    S --> D["Diagnostics FV and boot service"]
    S --> O["Other BDS actions"]
```

BDS locates Lenovo protocol `0697da7e-b2bb-49d0-9dfa-02eb499f9ffd` at RVA `0x2c48e` and calls its first slot at `0x2c4cc`. Its choice mapping at `0x2c502` observes indices 1 through 4, with setup mapped from 1 and diagnostics from 4. Actual dispatch at `0x2c642` is subject to any intervening boot-policy decision. The diagnostics branch resolves the protocol's second slot and passes the original FFS GUID. `S55-NOVO-BDS` records its LoadImage and option-submission paths and failure branches.

## Boot events and hotkeys

BDS locates the protocol installed by `MonitorKeyDxe`, plus optional SimpleTextInputEx on the console. If firmware-update state allows it, BDS sets up the event that filters scan/unicode pairs for console preparation and independently maps the monitored bitmap to a latched action. The latch reader also checks a separate SetupMenuService request. `S55-BDS-KEY-SELECTION` records the callbacks, optional veto and protocol GUIDs. Complete F2/F12/Novo physical mappings and the internal LoadFile boot associations remain open. PMF binds a ReadyToBoot callback at `0xbdd`. See `U55-HOTKEY`, the [literal and operand index](../../evidence/setup/xrefs.json), and the [14ASP9 documentation page](https://pcsupport.lenovo.com/us/en/products/laptops-and-netbooks/yoga-series/yoga-pro-7-14asp9/document-userguide/doc_userguide).

UEFI Boot Services, Runtime Services and standard protocol slots are cross-checked against [UefiSpec.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Uefi/UefiSpec.h), [LoadFile.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/LoadFile.h) and [FormBrowser2.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/FormBrowser2.h).

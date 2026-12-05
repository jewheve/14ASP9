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
| Front Page and Device Manager | The two modules install LoadFile instances. Front Page then has an audited one-handle SendForm call, and Device Manager validates the standard device-class GUID before constructing entries. `S55-FRONT`, `S55-DEVICE` | Private boot-policy context and availability on 14ASP9 remain open. |
| Boot Maintenance Manager and File Explorer | Separate form-package handles use shared package support and different form arrays. `S55-BOOTMAINT` | Registration and main form ownership are static. Complete callback and selection paths remain open. |
| Lenovo Novo Menu | `L05DxeServiceBody` builds its package list and prepares dynamic entries, then calls the browser at `0x24e2`. `S55-NOVO` | Static internal service route. Firmware event and keyboard policy need an independent board trace. |
| OS firmware-UI request | BDS reads both global indication variables. Bit 0 is the UEFI boot-to-firmware-UI request. The verified separate bit-2 path corresponds to capsule delivery in the standard, so it cannot corroborate the UI request. `S55-BDS-OS` | PSCN24WW support-bit observation and its end-to-end bit-0 branch remain open. |
| Diagnostics and maintenance | `UefiDiagnosticsApp` has its own static string resources and historical RPM code evidence. `BiosSelfHealingSmm` reads `MfgMode`. | Separate internal mechanisms. No end-to-end supported route to all engineering menus established. |

## Boot events and hotkeys

BDS has mapped ReadyToBoot and SimpleTextInputEx references. PMF directly binds a ReadyToBoot callback at `0xbdd`. Some BDS hotkey event preparation checks capsule delivery state. This evidence does not tie a concrete F2/F12 or Novo scan event on 14ASP9 to every firmware handler. Event and protocol literal references are available in [xrefs.json](../../evidence/setup/xrefs.json), and boot or key traces remain open under `U55-HOTKEY`. The platform's [Lenovo guide landing page](https://pcsupport.lenovo.com/us/en/products/laptops-and-netbooks/yoga-series/yoga-pro-7-14asp9/document-userguide/doc_userguide) lists the device guide. The entry evidence here uses the original image and does not substitute a guide for another Yoga model.

UEFI Boot Services, Runtime Services and standard protocol slots are cross-checked against [UefiSpec.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Uefi/UefiSpec.h), [LoadFile.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/LoadFile.h) and [FormBrowser2.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/FormBrowser2.h).

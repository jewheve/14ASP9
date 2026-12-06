# BIOS setup entry points

[Stage 56](../STAGE56.md) · [Stage 55](../STAGE55.md) · [Reviewed path records](../../evidence/setup/paths.json)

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
| BDS → SetupUtilityApp | FV2 lookup tests the exact SetupUtilityApp FFS GUID. LoadImage at RVA `0x1d5bf` and StartImage at `0x1d61c` follow success. `S55-BDS-APP` | Standard setup endpoint for the static OS request, Lenovo Novo choice and surviving key action 1. |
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

The pinned device path at BDS RVA `0x35058` on selector 2 matches BootManagerDxe's published path. Front Page separately registers its root path and can pass the Boot Manager path as a child target. The source of a request to open the Front Page root remains unresolved. See `S56-BDS-UI-BRANCH` and the [Stage 56 decision table](../STAGE56.md#checkpoint-1--bds-and-storage-paths).

## Boot events and hotkeys

BDS locates the protocol installed by `MonitorKeyDxe`, plus optional SimpleTextInputEx on the console. If firmware-update state allows it, BDS sets up the event that filters scan/unicode pairs for console preparation and independently maps the monitored bitmap to a latched action. The latch reader also checks the BDS request object monitored by SetupMenuService. `S55-BDS-KEY-SELECTION` records the callbacks, optional veto and protocol GUIDs. The EFI F2 and F12 input paths and one Front Page to Device Manager association are now traced. Physical feed and board-dependent dispatch remain open as scoped below. PMF binds a ReadyToBoot callback at `0xbdd`. See `U55-HOTKEY`, the [literal and operand index](../../evidence/setup/xrefs.json), and the [14ASP9 documentation page](https://pcsupport.lenovo.com/us/en/products/laptops-and-netbooks/yoga-series/yoga-pro-7-14asp9/document-userguide/doc_userguide).

### Input producers and BDS precedence

| Source | Original decision chain | Remaining condition |
| --- | --- | --- |
| Native EFI input | MonitorKey creates the protocol-notify event at `0x64c–0x726`. Callback at `0xd70` finds new SimpleTextInputEx handles. At `0xa7c` it registers the per-key notifications for `0x9ac`. The notification checks the shift-state validity condition and maps the scan code/modifiers in `0x728` to a one-hot dword at monitor instance `+0x20`, replacing the prior value. | A notified key requires an eligible input provider and valid matching state. The static image does not identify which active console instance originated each physical key on an actual boot. |
| Cached and legacy input | Protocol getter `0x7dc` takes its cached nonzero value first, translating the sentinel to zero. It can consume and clear enabled `PrePostHotkey` data with a successful nonzero read, select the legacy shared-buffer branch on its marker, or read the native bitmap. | Only MonitorKey had a direct UTF-16 `PrePostHotkey` reference in the 489-PE exact-name check. That check cannot identify an indirect producer or confirm which getter branch executed. |
| BDS action | Setup of the periodic key event is gated at `0x222ec` by secure-flash state and the capsule request bit. The callback `0x224d0` defers if the Novo HOB is present. Otherwise it checks the action table in priority order, then an optional policy veto before latching. `0x2c642` dispatches the surviving selector. | `OFFLINE_TESTED` EFI F2 produced mask `0x2` and selector 1 (setup), EFI F10 mask `0x8` and selector 3 (diagnostics branch), and EFI F12 mask `0x10` and selector 2 (Boot Manager). EFI F1 and Escape produced bitmap bits without an action in this table. This result is scoped to the selected original branches and synthetic valid EFI input. |
| BDS setup request | BDS `0x175a8` installs and dispatches a checkpoint with status dword `+4`, context pointer `+8`, and request bytes `+0x10/+0x11`. Calls at `0x5084` and `0xec70` arise from matching the BDS dynamic hotkey-option state machine and its readiness edge. Calls at `0x17755` and `0x1d6f9` forward upstream setup/boot preparation requests. If no action is latched, `0x22668–0x22758` uses a nonzero first request byte. | BDS service members +0x98 and +0xa0 append options and register them through SimpleTextInputEx. Their callers and option data determine actual board bindings. Results from the MonitorKey bitmap table cannot rule out other F1 or F2 paths. |
| SetupMenuService | The registration call at `0x1c9e` subscribes to the BDS checkpoint. Its callback `0x19e0` validates the object and a 10-byte `LBLDESP` record. When the qualifying first byte is 1 it updates status `+4`. BDS `0xf328`, `0x1777d` and `0x1d721` distinguish that status from the request. The post-logo driver can preserve the first byte, and the badging service clears it on an audited failure branch. | Producer of the value 1 and its effective cold-boot value are still open. |
| Lenovo EC precursor | PlatformStage1Pei caches board PCD `0x19000012` at `0x44a`. Both firmware PCD databases initialize the Boolean to 1. The enabled legacy EC transaction in `0x3026` tests a returned status bit and consumes it. The media-changed path creates the Novo GUID HOB at `0x2802`. BDS observes the HOB at `0x225af` and `0x2c322` before attempting the Lenovo service lookup, which can fail or return a non-launch selection. | The original image establishes the PEI transaction and BDS policy. The source of the EC bit inside PSEC24WW remains unresolved. |

`S55-MONITOR-INPUT`, `S55-SETUP-REQUEST` and `S55-NOVO-EC-HOB` link the original instructions and checked data operands. Lenovo's April 2025 guide for the 14ASP9 documents F1 before the logo, F12 for the boot menu, the Novo button hole, and Fn plus power as an alternative Novo entry. These are documented user entry points. The guide's F1 behavior and the isolated MonitorKey F1 outcome leave the precise board event-to-action path open. [Yoga Pro 7 14ASP9 user guide](https://device.report/m/7293ff15b9e86523a74bbf8f50488da23828b00e277b63faca541e08a31b4a9b)

### Internal loaders and service limits

`STATIC_VERIFIED`. Front Page selection at `0x1e5f` supplies the exact Device Manager vendor device path to the option builder at `0x763c`. It submits a tagged internal boot object through the H2O boot service. BDS installs the service at `0x31e2`; member `+0x88` at `0xad20` dispatches by object type. BDS `0x3690` classifies the two installed vendor paths and its launch helper can proceed to LoadImage. The DXE core resolves the handle, requests LoadFile at `0x109b0` and retries on Buffer Too Small at `0x109e0`. Front Page and Device Manager can display an interactive form before returning EFI_NOT_FOUND through their own loaders. The firmware-side Front Page to Device Manager edge is established. A documented or original active board selection that opens the root Front Page remains unestablished. `S55-INTERNAL-LOADFILE`

`STATIC_VERIFIED`. SetupUtility installs the interface used by the application's no-list fallback and the alternate BDS setup path. The initial +8 member checked by SetupUtilityApp is null. The +0x10 member called by BDS points to SetupUtility RVA `0x1848`, which initializes setup state and configuration services. SetupUtilityApp separately returns Access Denied on the preexisting setup marker, and a failed FormBrowser2 lookup after a valid list exits through cleanup. See `S55-SETUP-FALLBACK`.

`UNKNOWN`. BootOrderSmm's EC mailbox validation and protected-variable path, the SMM manufacturing branches, self-healing and the logo checkpoint are distinct state machines. They have not yielded an authorized engineering menu. The documented Novo diagnostic choice is the validated maintenance entry at this level. See `S55-SMM-MODES`, `S55-NOVO-BDS` and `U55-MFG`.

UEFI Boot Services, Runtime Services and standard protocol slots are cross-checked against [UefiSpec.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Uefi/UefiSpec.h), [LoadFile.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/LoadFile.h) and [FormBrowser2.h](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/FormBrowser2.h).

### Checkpoint 3 literal search

The complete 24-byte Front Page vendor device path was found in BdsDxe and FrontPageDxe across 489 hash-checked original PE files. The BDS operand supplies the previously audited path classifier. The CBMR file GUID has one literal hit, within CbmrApp. A caller can assemble a device path, receive it from another component, or use a protocol. The split-GUID producers for CBMR were verified at checkpoint 7. The Front Page root remains open. [Replay and exact offsets](../../verification/stage56-checkpoint3-setup.json)

## Cloud Recovery option and conditional launch

`BdsDxe`, `BootManagerDxe` and `BootMaintDxe` construct the same CBMR file name and use the `Setup +0x293` field as an eligibility gate. The BDS producer can reach the option writer. Independent BDS dispatch can reach the application StartImage call with a selected volume and exact-success load. This is a firmware-side route. Supported menu access on the 14ASP9 remains UNKNOWN. [Native decisions and scope](STAGE56_BATCH7.md#cloud-recovery)

The later native replay identifies H2OFormBrowserDxe as the provider of the BDS Cloud confirmation result. BDS reaches the recovery image only after the accepted control reaches its original key-result check. [Cloud consent route](STAGE56_BATCH8.md#cloud-consent-path)

## Front Page enrollment checkpoint

BDS `0x2fda` triggers the shared checkpoint in which FrontPageDxe registers its `0x1edc` callback. The callback obtains the required browser protocol before package publication. This establishes the native enrollment producer. The separate device-path request to display the root page remains open. [Enrollment path and conditions](STAGE56_BATCH9.md#front-page-enrollment)

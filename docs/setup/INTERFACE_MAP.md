# Interface map

The [Stage 56 EFI application inventory](../../evidence/setup/app-interfaces.json) indexes the four executable application records, including CapsuleUpdateApp and CbmrApp alongside the existing SetupUtilityApp and diagnostics entries. The [native app routes](../STAGE56.md#checkpoint-2--amd-pbs-defaults-and-internal-applications) include the recovery text renderer.

[Stage 55](../STAGE55.md) · [Interfaces](../../evidence/setup/interfaces.json) · [FormSets](../../evidence/setup/formsets.json) · [Forms](../../evidence/setup/forms.json)

## Interface hierarchy

```mermaid
flowchart TD
    START["Firmware setup entries"] --> H2O["SetupUtilityApp and H2O browser"]
    START --> MGR["Front Page and Device Manager"]
    START --> NOVO["Lenovo Novo Menu"]
    H2O --> SET["Information, Configuration, Security, Boot, Exit"]
    H2O --> EXT["Additional profile pages"]
    MGR --> CLASS["Device-class FormSets"]
    MGR -. "Context-dependent" .-> TOOLS["Management and maintenance tools"]
```

The diagram maps the verified producers and relevant grouping. Device-class FormSets have class GUID `93039971-8545-4b04-b45e-32eb8326040e`. DeviceManager's membership check is in `S55-DEVICE`. It examines present HII form sets in that route. Each device driver must first register a usable package for the filter to see it. The separate SetupUtilityApp profile selector is `S55-BROWSER-PROFILE`.

Two FormSets share the File Explorer GUID `fe561596-e6bf-41a6-8376-c72b719874d0` in the RAIDXpert2 and RAM Disk images. Preserve those rows separately because ownership, callbacks and HII handles differ. BootMaintDxe's File Explorer uses its own GUID. Main, Advanced, and Advance are three different FormSets. Advance has an audited SetupUtility registration row and the Insyde System Setup class. It has no row in either CrbItem profile. AMD Overclocking has a conditional removal path, and PMF has its own post-registration validation and cleanup. See `S55-BROWSER-CONTEXT`, `S55-AOD-REMOVE` and `S55-PMF-REGISTER-DECISIONS`. Appearance through a different supported context remains open for these three menus.

## Priority interfaces by entry route

The table states the static registration branch, the lifetime requirement and the reached selection path for each interface. Each actual board status depends on the registered instances and boot context.

| Interface | Registration and lifetime | Eligibility and verified caller | Board evidence and support |
| --- | --- | --- | --- |
| Advance | SetupUtility's nine-row loop publishes its package on the successful installation path. SetupUtilityApp explicitly includes its primary FormSet at ordered row 2. | The standard app's parsed H2O setup context drops it through either CrbItem profile when the helper reaches writeback. The early helper failure path can carry the original list onward. | No observed or documented supported Advance route. A package registration and a position in the original app list are independently established. `S55-APP-HANDLE-ROUTE`, `S55-BROWSER-CONTEXT` |
| AMD Overclocking | AOD family dispatch, protocol dependencies and operation 8 can install it. Unsupported capability, selected callback failures or failed first persistence can remove it. | Omitted from the normal app's ordered GUID rows and CrbItem profiles. Device Manager can generate a nested ref if the package is still present and passes class and export checks. H2O can follow that ref if lookup, form and selection policy permit. PBO's inner link uses data byte 4 derived from the effective NBIO mask, which can be recalculated in DXE. | The owner observed capability byte 4 equal to 1. Present HII handle and a supported entry remain open. `S55-AOD-REMOVE`, `S55-AOD-CAPABILITY`, `S55-DEVICE-HII-ROUTE` |
| AMD PMF Feature | Board DXE installs Config Access and the HII resource. Its mode-specific validation and initialization branches can clean up the handles. PEI byte 0 gates the CPM table independently. | Omitted from the app ordered rows and both CrbItem profiles. Device Manager can generate a device-class ref under the live package and export prerequisites. The H2O target selection then uses its own gates. ReadyToBoot handles OEM ACPI publication on its own path. | No board handle/lifetime capture or documented PMF setup entry. `S55-PMF-REGISTER-DECISIONS`, `S55-DEVICE-HII-ROUTE` |
| Front Page | Its HII handle and LoadFile vendor device path are installed on the successful driver path. LoadFile tests the cached HII handle. | The loader invokes SendForm with its own handle. BDS classifies the exact path; the separately verified user-facing boot picker goes through a different device path. | No verified board selection into this root or documented endpoint. `S55-FRONT`, `S55-INTERNAL-LOADFILE` |
| Device Manager | Its protocol is bound to its own vendor device path and root HII package. LoadFile resolves the root FormSet from the current HII list before SendForm with one root handle. | Front Page action supplies this exact device path. Manager later builds child refs using the primary FormSet GUID of each exported, matching device-class package. | Reachable from the internal Front Page path when its prerequisites hold. A documented board entry for the root remains open. `S55-DEVICE`, `S55-INTERNAL-LOADFILE`, `S55-DEVICE-HII-ROUTE` |
| RAIDXpert2 | Two DEPEX markers gate driver dispatch. The second can come through BDS storage policy or DelayUefiRaidOprom controller matching. The driver initializes its own context, installs Config Access and adds its HII packages on success. | Device Manager can create the reference if the package was registered and exported. H2O resolves the target in the current database when the user selects the ref. No live storage-policy/controller result or direct SendForm from its audited FormBrowser2 slot +8. | No board evidence of enrollment, persistence after health checks, or documented root entry. `S55-RAID-DISPATCH`, `S55-DEVICE-HII-ROUTE` |
| Novo, diagnostics and service | Novo builds its HII list through the Lenovo DXE service when BDS selects it. A validated diagnostic result submits the distinct diagnostic FV file to the boot service. | Lenovo documents Novo and the diagnostics workflow for Yoga. [Lenovo diagnostics guide](https://pcsupport.lenovo.com/us/en/solutions/ht516007) Self-healing, boot order and manufacturing state have independent checks and callers. | Manufacturer engineering tooling, activation and authorization are still open on this board. `S55-NOVO-EC-HOB`, `S55-NOVO-BDS`, `S55-SMM-MODES` |

AOD RVA `0x7405`, SetupUtility RVA `0xc360` and RAIDXpert2 RVA `0x33fee` use FormBrowser2 member +8. This is BrowserCallback, whose standard ABI differs from SendForm at member +0. Those sites therefore establish configuration exchange. In the child navigation path, H2O reads the REF length, target FormSet GUID and optional device-path string, then attempts the target in the live HII database. See the [browser child decision](ACTIVATION_MAP.md#caller-state-before-the-browser). [Pinned FormBrowser2 definition](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/FormBrowser2.h)

## All static FormSet instances

The last column links to the exact `S55-` path ID suffix when a registration route was reviewed. Other rows have at least the bounded package and IFR evidence. The internal non-IFR paths, dynamic candidates, module inventory and lifecycle fields are in the linked JSON.

| Title | Module | FormSet GUID | Evidence ID | Registration evidence |
| --- | --- | --- | --- | --- |
| Boot Manager | BootManagerDxe | `847bc3fe-b974-446d-9449-5ad5412e993b` | `FS:decoded-main:3e9338` | BOOTMANAGER |
| Boot Maintenance Manager | BootMaintDxe | `642237c7-35d4-472d-8365-12e0ccf27a22` | `FS:decoded-main:462a38` | BOOTMAINT |
| File Explorer | BootMaintDxe | `1f2d63e1-febd-4dc7-9cc5-ba2b1cef9c5b` | `FS:decoded-main:4630f8` | BOOTMAINT |
| Device Manager | DeviceManagerDxe | `3ebfa8e6-511d-4b5b-a95f-fb38260f1c27` | `FS:decoded-main:472ba4` | DEVICE |
| Driver Health Manager | DriverHealthManagerDxe | `4296d9f4-f6fc-4dde-8685-8ce2d79d90f0` | `FS:decoded-main:4d0dd8` | DRIVERHEALTH |
| Driver Health Manager | DriverHealthManagerDxe | `cfb3b000-0b63-444b-b1d1-12d5d95dc4fc` | `FS:decoded-main:4d0ea8` | DRIVERHEALTH |
| Administer Secure Boot | SecureBootMgrDxe | `aa1305b9-01f3-4afb-920e-c9b979a852fd` | `FS:decoded-main:4e94a0` | SECUREBOOT-HII |
| H2O Form Dialog · One Of | H2OFormDialogDxe | `f8dd52f1-2327-4f64-883a-49718dd79be7` | `FS:decoded-main:b34cac` | FORMDIALOG |
| H2O Form Dialog · Numeric | H2OFormDialogDxe | `c31b2733-37a7-43c1-bab7-cbb1f19edef9` | `FS:decoded-main:b354fc` | FORMDIALOG |
| H2O Form Dialog · Password | H2OFormDialogDxe | `a294e412-e111-4a1b-b2f9-97185fbbfc76` | `FS:decoded-main:b3610c` | FORMDIALOG |
| H2O Form Dialog · Ordered List | H2OFormDialogDxe | `63e3c9de-21b4-41e9-bff6-2af64184ba18` | `FS:decoded-main:b36ccc` | FORMDIALOG |
| H2O Form Dialog · Checkbox | H2OFormDialogDxe | `a770d44c-fd0c-4a93-9dd9-fd5186b24037` | `FS:decoded-main:b3788c` | FORMDIALOG |
| H2O Form Dialog · Time | H2OFormDialogDxe | `727efa2e-92d2-457c-bdb6-ace1d76f5b20` | `FS:decoded-main:b3849c` | FORMDIALOG |
| H2O Form Dialog · String | H2OFormDialogDxe | `a65e6784-d536-4d44-aab4-70835fa58534` | `FS:decoded-main:b3905c` | FORMDIALOG |
| H2O Form Dialog · Date | H2OFormDialogDxe | `97c80457-12f3-4ce2-88d2-6cf8c4663ee8` | `FS:decoded-main:b39c6c` | FORMDIALOG |
| IPv4 Network Configuration | Ip4Dxe | `9b942747-154e-4d29-a436-bf7100c8b53b` | `FS:decoded-main:b68dc8` | NETWORK-HII |
| IPv6 Network Configuration | Ip6Dxe | `02eea107-98db-400e-9830-460a1542d799` | `FS:decoded-main:b9f350` | NETWORK-HII |
| HTTP / HTTPS Boot Configuration | HttpBootDxe | `4d20583a-7765-4e7a-8a67-dcde74ee3ec5` | `FS:decoded-main:bf6a10` | NETWORK-HII |
| HTTP / HTTPS Boot Configuration | HttpBootDxe | `43a98563-8d7d-4969-b19f-fc14b1f836c9` | `FS:decoded-main:bf6bf0` | NETWORK-HII |
| TLS Certificate Manager | TlsDxe | `b0eae4f8-9a04-4c6d-a748-793daa0f65df` | `FS:decoded-main:cb34c0` | NETWORK-HII |
| RAM Disk Configuration | RamDiskDxe | `2a46715f-3581-4a55-8e73-2b769aaa30c5` | `FS:decoded-main:d12488` | RAMDISK |
| File Explorer | RamDiskDxe | `fe561596-e6bf-41a6-8376-c72b719874d0` | `FS:decoded-main:d12718` | RAMDISK |
| AMD PBS | AmdPbsSetupDxe | `b863b959-0ec6-4033-99c1-8fd89f040222` | `FS:decoded-main:d988cc` | AMD-PBS |
| AMD PMF Feature | AmdCpmPmfBoardDxe | `6a1c2aea-f71e-43d7-b17f-f551b89257db` | `FS:decoded-main:db6f50` | PMF-REGISTER |
| AMD Overclocking | AodDxe | `a76bb45e-89fa-ecaa-adee-66ac922e6f7d` | `FS:decoded-main:df2fac` | AOD-REGISTER |
| RAIDXpert2 Configuration Utility | RAIDXpert2_F50_0x00 | `aa5d54a2-59c8-458b-80d8-e41944ad1d99` | `FS:decoded-main:e583c8` | RAIDXPERT |
| File Explorer | RAIDXpert2_F50_0x00 | `fe561596-e6bf-41a6-8376-c72b719874d0` | `FS:decoded-main:e5ffc8` | RAIDXPERT |
| Configuration | SetupUtility | `f500784d-75b5-41fa-b7d5-d4137daeedb8` | `FS:decoded-main:ed5c2c` | SETUP-REGISTER |
| Power | SetupUtility | `a6712873-925f-46c6-90b4-a40f86a0917b` | `FS:decoded-main:ed779c` | SETUP-REGISTER |
| Advanced | SetupUtility | `c6d4769e-7f48-4d2a-98e9-87adccf35ccc` | `FS:decoded-main:ed89fc` | SETUP-REGISTER |
| Information | SetupUtility | `1d09183d-66a4-489d-9fca-ca8e6feff971` | `FS:decoded-main:eda92c` | SETUP-REGISTER |
| Advance | SetupUtility | `c392d549-27eb-4f46-8a11-9f5df55a9c8b` | `FS:decoded-main:edbaec` | SETUP-REGISTER |
| Main | SetupUtility | `c1e0b01a-607e-4b75-b8bb-0631ecfaacf2` | `FS:decoded-main:f086ac` | SETUP-REGISTER |
| Boot | SetupUtility | `2d068309-12ac-45ab-9600-9187513ccdd8` | `FS:decoded-main:f098fc` | SETUP-REGISTER |
| Security | SetupUtility | `5204f764-df25-48a2-b337-9ec122b85e0d` | `FS:decoded-main:f0b62c` | SETUP-REGISTER |
| Exit | SetupUtility | `b6936426-fb04-4a7b-aa51-fd49397cdc01` | `FS:decoded-main:f0d30c` | SETUP-REGISTER |
| Front Page | FrontPageDxe | `9e0c30bc-3f06-4ba6-8288-09179b855dbe` | `FS:decoded-main:10ec710` | FRONT |
| Novo Menu | L05DxeServiceBody | `a6a8c55c-455c-212e-08d3-05a05e811252` | `FS:decoded-main:11a3e2c` | NOVO |
| AMD CBS | CbsSetupDxeSTX | `b04535e3-3004-4946-9eb7-149428983053` | `FS:decoded-main:1ae0b7c` | AMD-CBS |
| Broadcom NetXtreme Gigabit Ethernet | b57undix64 | `61fa5536-fe13-4b37-b1d0-0e7cdbd517f2` | `FS:decoded-main:1af4eb8` | BROADCOM-HII |
| Realtek Ethernet Controller | RtkUndiDxe | `cee81408-4764-4314-ab17-5d61691bda1f` | `FS:decoded-main:1b64828` | REALTEK-HII |

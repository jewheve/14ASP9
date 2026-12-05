# Setup architecture

[Stage 55](../STAGE55.md) · [Database](../../evidence/setup/README.md)

The image contains several menu producers and both standard UEFI and Insyde-specific paths. A successful driver dispatch can construct one or several HII package lists. The browser works with the resulting handles and applies context-specific handle selection and per-form expressions. Persistence and hardware consumption have their own error paths.

## Architecture

```mermaid
flowchart TD
    FV["FV dispatch and DEPEX"] --> PUB["Package providers"]
    PUB --> DB["HII Database"]
    DB --> FB["H2O Form Browser"]
    BDS["BDS and SetupUtilityApp"] --> FB
    FB --> CFG["Config Access and variable services"]
    CFG --> PEI["PEI policy and PCD"]
    CFG --> CPM["AMD CPM and ACPI"]
```

| Edge | Evidence |
| --- | --- |
| FFS dispatch dependencies | Individual expressions in [depex.json](../../evidence/setup/depex.json). Dispatch success and callback results remain runtime state. |
| SetupUtility and PMF → HII database | `S55-SETUP-REGISTER` constructs a list from generated arrays. `S55-PMF-REGISTER` passes a PE HII resource list through the HII Package List protocol. |
| BDS and SetupUtilityApp → browser | `S55-BDS-APP` and `S55-APP-SENDFORM`. Front Page, Device Manager and Novo have independent paths. |
| Browser → persistence | `S55-SETUP-SAVE`. SystemConfig header and routing are semantically distinct from the backend variable. |
| Persistence → AMD policy | `S55-AOD-PCD`, `S55-NBIO-SMU` and `S55-PMF-APPLY`. |

## Registration control flow

```mermaid
flowchart TD
    OPEN["Open PMF HII resource"] --> OK{"Resource and install succeeded"}
    OK -->|"Yes"| ADD["NewPackageList"]
    OK -->|"No"| ERR["Return EFI error"]
    ADD --> VAR{"Read PmfSetupVar"}
    VAR -->|"Available"| VALID["Validate existing configuration"]
    VAR -->|"Read error"| INIT["Initialize and validate"]
    VALID -->|"Accepted"| LOAD["Apply CPM policy"]
    INIT -->|"Accepted"| LOAD
    VALID -->|"Rejected"| CLEAN["Remove package and interface"]
    INIT -->|"Rejected"| CLEAN
```

The diagram shows the PMF board DXE branches covered by `S55-PMF-REGISTER`. Initialization can include a variable read-back. Resource-open, interface-install and NewPackageList failures can return before variable processing.

## Configuration data flow

```mermaid
flowchart TB
    Q["Question and VarStore IDs"] --> BUF["Working configuration buffer"]
    BUF --> ROUTE["RouteConfig and owner handler"]
    ROUTE --> VAR["EFI variable or driver state"]
    VAR --> PEI["PEI readers"]
    VAR --> DXE["DXE policy readers"]
    PEI --> PCD["AMD PCD and SMU messages"]
    DXE --> ACPI["AMD CPM and ACPI"]
```

The [UEFI HII processing contract](https://uefi.org/specs/UEFI/2.10/35_HII_Configuration_Processing_and_Browser_Protocol.html) defines Config Routing, Config Access and FormBrowser2. EDK II stable202508 supplies independently reviewable layout and behavior references. Relevant symbols are `HiiAddPackages` in [HiiLib.c](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdeModulePkg/Library/UefiHiiLib/HiiLib.c), `HiiNewPackageList` and `HiiUpdatePackageList` in [Database.c](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdeModulePkg/Universal/HiiDatabaseDxe/Database.c), and `HiiConfigRoutingRouteConfig` in [ConfigRouting.c](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdeModulePkg/Universal/HiiDatabaseDxe/ConfigRouting.c). The vendor paths have their own evidence windows.

## Lifecycle and state transitions

```mermaid
stateDiagram-v2
    [*] --> InImage
    InImage --> Dispatched: firmware dispatch
    Dispatched --> Registered: package creation succeeds
    Registered --> Candidate: browser lists handle
    Candidate --> Presented: profile and IFR allow
    Presented --> Routed: accepted submission
    Routed --> Consumed: policy reads backed state
    Registered --> Removed: package removal
    Candidate --> Registered: filtered from current view
```

`S55-PMF-REGISTER` provides a concrete cleanup path returning a failed initialization from Registered to Removed. `S55-BROWSER-PROFILE` implements the Candidate-to-Registered edge for its input list. The filter neither publishes a missing handle nor deletes its package list. `S55-SETUP-SAVE` establishes one persistent variable route. An observed store descriptor or a default is insufficient to prove any later transition.

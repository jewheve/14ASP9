# Activation and configuration gates

[Stage 55](../STAGE55.md) · [Conditions](../../evidence/setup/conditions.json) · [Reviewed paths](../../evidence/setup/paths.json)

## Dependency graph

```mermaid
flowchart TD
    D["Protocol or PPI DEPEX"] --> R["Provider registration"]
    R --> H["Current HII handles"]
    G["CrbItem and outer browser predicate"] --> S["Profile selection"]
    H --> S
    S --> E["IFR predicates and callbacks"]
    V["Question and rule inputs"] --> E
    E --> C["Validation and routing"]
```

| Gate | Verified result | Remaining conditions |
| --- | --- | --- |
| Dispatch | 472 bounded postfix expressions link to FFS and module instances. Class GUIDs do not serve as DEPEX. | Dynamic installation order and all device-specific provider branches. |
| Registration and removal | The SetupUtility nine-row loop, PMF resource registration and cleanup, and AOD capability removal have original call sites. `S55-PMF-REGISTER-DECISIONS`, `S55-AOD-REMOVE` | Other package owners and downstream HII callbacks may have independent removal paths. |
| Profile eligibility | `S55-BROWSER-CONTEXT` finds the setup class in the first parsed class GUID. A matching object invokes the `CrbItem` profile selector over input handles. Read error supplies the limited profile value. | Actual parsed handles and the cold-boot value on each board route. |
| Visibility and read-only state | The database preserves enclosing `SuppressIf`, `GrayOutIf`, and `DisableIf` expressions, plus question flags, dynamic labels, refresh IDs and GUID extensions. | Tables require vendor evaluation context, callbacks and values. General vendor IFR expression execution remains unverified. |
| Validation | `NoSubmitIf`, `InconsistentIf` and `WarningIf` are preserved with expression and string locator. `S55-SETUP-SAVE` verifies selected header and storage handling in original instructions. | Untraced Config Access methods can reject or rewrite values. |
| Factory/engineering state | `S55-SMM-MODES` proves separate `CrbItem` and `MfgMode` objects. The latter also has a Lenovo self-healing reader that tests successful read of zero. | Complete writer authorization and boot policy are unresolved. No verified supported engineering entry on this board. |

## Browser context and profile

The parser reads primary FormSet identity at opcode `+0x02` into its object at `+0x6c`. At RVA `0x1f0e4` it instead copies the class GUID array from opcode `+0x17` to object `+0x84`. The predicate at `0x20f0` compares the first class GUID to `9f85453e-2f03-4989-ad3b-4a840791af3a`, starting with the active object and falling back to the canonical parsed list. SendForm parses missing handles before invoking the navigation builder. The builder clones the input array, calls the profile helper when the class matches, and stores an index back into the original array. It consumes the resulting count independently of the helper's status. The first derived index supplies the initial handle. See `S55-BROWSER-CONTEXT`.

| Browser case | Consequence |
| --- | --- |
| Setup class absent from the inspected first-class slots | Build navigation from the copied input unchanged. |
| Setup class present and the secondary helper fails before list writeback | Build navigation from the copied input and original count. Allocation of the outer copy or the index can fail separately. |
| Secondary helper reaches writeback | Build navigation from the retained count. It exports existing HII package lists and matches FormSet GUIDs inside forms packages. It cannot add missing handles. A result of zero is possible, including for an unrecognized selector. |
| Non-null caller GUID with Front Page/Boot Manager match or auxiliary vendor protocol available | Execute an independent SendForm preflight helper before the profile decision. Its remaining display-service internals are open. |

The extended profile enables Information, Configuration, Main, Advanced, Security, Power, Boot, AMD PBS, AMD CBS and Exit. The limited profile enables Information, Configuration, Security, Boot and Exit. Advance, AMD Overclocking and AMD PMF Feature have no row in either table. Registration, navigation and IFR evaluation are separate decisions. [Raw profile table records](../../evidence/setup/activation-tables.json)

## Activation dependencies

```mermaid
flowchart TD
    C["CrbItem read"] --> OK{"Read succeeded"}
    OK -->|"No"| LIMIT["Limited profile"]
    OK -->|"Yes"| VAL{"Known profile value"}
    VAL -->|"Extended"| FULL["Extended profile"]
    VAL -->|"Limited"| LIMIT
    VAL -->|"Other"| EMPTY["No selected handles in helper"]
    FULL --> H["Matching available handles only"]
    LIMIT --> H
```

The flowchart covers the successful allocation and protocol prerequisites within the gated helper. Both profiles pass through the existing handle-to-FormSet match. The branch for other values can return an empty retained list. This is a static description of an internal selector and does not establish authorization or a supported way to change the selector.

PCD v7 database descriptors have reproducible static framing in [Stage 9](../STAGE9.md). Stage 55 proves the PCD consumer for one thermal path. HOB, APOB, APCB, CPUID, EC and platform IDs are tracked as unresolved activation sources where no original setter-to-decision link was established. Existing processor and board derivations from [Stage 15](../STAGE15.md), [Stage 30](../STAGE30.md), and [Stage 54](../STAGE54.md) keep their original scope.

## Caller state before the browser

| Decision owner | Inputs, failure and consequence |
| --- | --- |
| SetupUtilityApp | Enumerates the current HII forms database, then uses 12 ordered rows with the primary-FormSet matcher on the recorded row modes. The second pass considers Insyde System Setup class, form/control tags, and a configuration gate. If successful, `0x11aa` sends the selected array and form ID 1. The GUID argument is a non-null pointer to the all-zero GUID. The marker and fallback paths are in `S55-SETUP-FALLBACK`. |
| H2O | Copies the caller's handles, parses missing packages, selects the current parsed object, and builds a navigation index from eligible handles. It uses a filtered count even when the helper reports an error after writeback. The first surviving index refers back to the original caller array. `S55-BROWSER-CONTEXT`, `S55-APP-HANDLE-ROUTE` |
| Front Page and Device Manager | Front Page calls the browser with its cached package and later submits the Device Manager vendor path on the corresponding action. Device Manager sends one root handle and generates child references from independent HII enumeration, matching the device class then recording the child's primary GUID. Missing root, failed export and absent children are separate decisions. `S55-INTERNAL-LOADFILE`, `S55-DEVICE-HII-ROUTE` |
| Storage-policy dispatch | DxePlatform's predicate publishes one RAID DEPEX marker. BDS checks a Boolean PCD and setup bytes before installing a second marker and dispatching. DelayUefiRaidOprom can publish the latter on an eligible controller/boot-policy path. These gates precede the separate RAIDXpert HII registration and Device Manager check. `S55-RAID-DISPATCH` |
| Board services | Novo HOB, monitor bitmap, BDS checkpoint status, AOD support byte and PMF policy table are distinct inputs produced at different boot points. MfgMode affects Lenovo self-healing on its reviewed branch. A single engineering activation switch has not been identified. `S55-NOVO-EC-HOB`, `S55-MONITOR-INPUT`, `S55-SETUP-REQUEST`, `S55-SMM-MODES` |

### Device Manager child selection

Device Manager `0x82b8–0x836b` emits a REF opcode `0x0f` with the primary FormSet GUID and optional device-path text token. H2O `0x1f1e1–0x1f283` copies the GUID and token into the parsed object after length checks. The selection handler at `0x174b7` invokes `0x15e5c` on the eligible REF branch. The nonempty string path requires the device-path converter and matches both the owning device-path handle and primary FormSet GUID in the exported package. When appropriate it falls back to a GUID-only lookup through a fresh HII handle array. A missing conversion protocol exits that branch. A missing target after the lookup restores prior state. An eligible transition stores the new handle, GUID, form and question IDs and sets action 2. H2O `0x5787` then loops into the parser for that selected handle.

This child navigation uses the registered HII database independently of the initial SendForm handle array. It provides a conditional firmware-internal route from Device Manager to registered child FormSets, including AOD, PMF and RAIDXpert2 when their registration and eligibility hold. Device Manager's root entry, active enrolled packages and route-specific form predicates are tracked separately. `S55-DEVICE-HII-ROUTE`

## AMD Overclocking and PMF lifecycle

| Gate | AMD Overclocking | AMD PMF Feature |
| --- | --- | --- |
| Registration prerequisites | AOD examines masked CPUID leaf `0x80000001`, registers a family descriptor through DynamicEx, resolves three HII protocols and dispatches operation 8. | PMF opens the PE HII resource protocol, installs Config Access and registers the package. |
| Store and validation | The stored value is read before operation 6. An absent variable falls through to capability projection. A different read error returns before that operation. For a changed projection the handler runs type-3 callbacks and saves the rebuilt buffer. | DXE reads the 341-byte store and validates using mode 2. After a read failure it attempts variable initialization, validates using mode 1 and rereads. |
| Removal | Operation 6 Unsupported removes the entry. A type-3 callback failure or first persistence failure also removes it. Other negative operation-6 results skip that entry from this branch. | Failed mode validation or a failed initialization write calls cleanup, which removes saved HII and Config Access handles. NewPackageList, subsequent read-back and policy errors have their own return branches. |
| Runtime policy | The GUID HOB and the NBIO capability reply feed the PBO visibility byte. See `S55-AOD-DISPATCH`, `S55-AOD-CAPABILITY`, `S55-AOD-REMOVE`. | The PEIM's device-support gate controls publication of the CPM table. DXE's registration is a separate path. See `S55-PMF-REGISTER-DECISIONS`, `S55-PMF-APPLY`. |

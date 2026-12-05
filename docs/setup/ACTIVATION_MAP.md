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

## AMD Overclocking and PMF lifecycle

| Gate | AMD Overclocking | AMD PMF Feature |
| --- | --- | --- |
| Registration prerequisites | AOD examines masked CPUID leaf `0x80000001`, registers a family descriptor through DynamicEx, resolves three HII protocols and dispatches operation 8. | PMF opens the PE HII resource protocol, installs Config Access and registers the package. |
| Store and validation | The stored value is read before operation 6. An absent variable falls through to capability projection. A different read error returns before that operation. For a changed projection the handler runs type-3 callbacks and saves the rebuilt buffer. | DXE reads the 341-byte store and validates using mode 2. After a read failure it attempts variable initialization, validates using mode 1 and rereads. |
| Removal | Operation 6 Unsupported removes the entry. A type-3 callback failure or first persistence failure also removes it. Other negative operation-6 results skip that entry from this branch. | Failed mode validation or a failed initialization write calls cleanup, which removes saved HII and Config Access handles. NewPackageList, subsequent read-back and policy errors have their own return branches. |
| Runtime policy | The GUID HOB and the NBIO capability reply feed the PBO visibility byte. See `S55-AOD-DISPATCH`, `S55-AOD-CAPABILITY`, `S55-AOD-REMOVE`. | The PEIM's device-support gate controls publication of the CPM table. DXE's registration is a separate path. See `S55-PMF-REGISTER-DECISIONS`, `S55-PMF-APPLY`. |

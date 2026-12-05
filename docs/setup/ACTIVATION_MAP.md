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
| Registration and removal | The SetupUtility nine-row loop and PMF resource registration/cleanup have original call sites. | Removal can also happen through untraced owner callbacks and other HII consumers. |
| Profile eligibility | One-byte `CrbItem` is read in `S55-BROWSER-PROFILE`. Read error supplies the limited profile value. Both profiles only reorder and retain matching input handles. | Whether the outer helper gate runs for each entry context, and which value the shipping board provides. |
| Visibility and read-only state | The database preserves enclosing `SuppressIf`, `GrayOutIf`, and `DisableIf` expressions, plus question flags, dynamic labels, refresh IDs and GUID extensions. | Tables require vendor evaluation context, callbacks and values. General vendor IFR expression execution remains unverified. |
| Validation | `NoSubmitIf`, `InconsistentIf` and `WarningIf` are preserved with expression and string locator. `S55-SETUP-SAVE` verifies selected header and storage handling in original instructions. | Untraced Config Access methods can reject or rewrite values. |
| Factory/engineering state | `S55-SMM-MODES` proves separate `CrbItem` and `MfgMode` objects. The latter also has a Lenovo self-healing reader that tests successful read of zero. | Complete writer authorization and boot policy are unresolved. No verified supported engineering entry on this board. |

## Browser profile contents

The 10 records in each table contain a FormSet GUID and an enable byte. In table order, the extended branch includes Information, Configuration, Main, Advanced, Security, Power, Boot, AMD PBS, AMD CBS and Exit. The limited branch includes Information, Configuration, Security, Boot and Exit. Advance, AMD Overclocking and AMD PMF Feature have no row in either table. The raw table bytes and record relations are represented by [activation-tables.json](../../evidence/setup/activation-tables.json). The two comparison branches and same-list fallback are audited at `H2OFormBrowserDxe` RVA `[0x31d3c,0x31f4c)`. Eligibility on any other browser route stays open.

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

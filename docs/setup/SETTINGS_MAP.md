# Settings and effects

[Stage 55](../STAGE55.md) · [Question records](../../evidence/setup/questions.json) · [VarStores](../../evidence/setup/varstores.json) · [Condition expressions](../../evidence/setup/conditions.json)

The question index covers OneOf, CheckBox, Numeric, Password, Action, Ref, Date, Time and String in the static image. The H2O Ordered List dialog has a FormSet. The scanned IFR does not contain a question of type OrderedList. A question ID may repeat and can be zero. Use the package/offset key or FormSet, Form ID and Question ID together. Of 312 Ref question records, 301 resolve to a single static form and 11 lack a static form target in the index. Dynamic callbacks, default references, zero operands and separate handle contexts can supply other destinations.

Each record carries the original opcode coordinate, prompt and help IDs, candidate prompt or original label when resolvable, VarStore and storage interpretation, widths, flags, choices and defaults, and condition IDs. Help locators contain package identity, offset, encoding, length and a hash. This keeps proprietary help prose local and preserves the exact text reference. En-US label association by same-FFS ID coverage is weaker than a native call or resource list. Independent IFRExtractor output also demonstrates this ambiguity by pairing some valid options with unrelated strings from a different package.

| Setting or action | Static identity | Application and support |
| --- | --- | --- |
| Precision Boost Overdrive | `Q:decoded-main:df4b5c`, AOD byte 148. Standard IFR option is Auto (255). | The audited PEI thermal path tests this byte. The complete derivation and board support are unknown. |
| Platform Thermal Throttle Ctrl and Limit | `Q:decoded-main:df4f6f` and `Q:decoded-main:df4fa8`, bytes 186 and 187. Control Auto/Manual. Limit is one byte and standard default 0. | Conditional original AOD → PCD → NBIO message path. Visibility and effective application differ. See [power and thermal](POWER_THERMAL_MAP.md). |
| Thermal Control and TjMax | `Q:decoded-main:1ae5729` and `Q:decoded-main:1ae5756`, CBS byte 445 and 32-bit field at byte 446. | Native CBS defaults exist. The link to a concrete hardware setting remains unresolved. |
| PMF Device Support | `Q:decoded-main:db6faf`, byte 0. The standard IFR option marks Enabled. | PEIM gates the `$AE0` publication path on a successful variable read of zero. The live value stays unknown. |
| PMF Fan Table Index and throttle tuples | Starting at `Q:decoded-main:db7a7b` plus neighboring per-state settings. | Verified projection into 16 records when its gate is true. No verified mapping from these indices to physical curves or RPM. |
| Charge in Battery Mode and Disable Built-in battery | `Q:decoded-main:ed608f` and `Q:decoded-main:ed60ce`. The former is a SystemConfig choice. The latter is a callback action with no declared buffer field. | A different question kind and persistence mechanism. Controller validation and board behavior remain unknown. |
| Charger mode BYPASS | `Q:decoded-main:d9a830`, PBS byte 19. | IFR declaration. Charger/EC consumer unresolved. |
| SmartShift Control and Enable | `Q:decoded-main:1ae5f47`, `Q:decoded-main:1ae5f74`. | CBS store and condition evidence. Board availability and hardware application remain unknown. |

Standard, manufacturing and other default IDs are recorded as independent sources. A checkbox has per-class flags. OneOf options can have class flags and scoped conditions. Explicit default opcodes can carry values or expressions. Driver callbacks, alternate defaults and persisted value precedence are out of scope unless a reviewed path proves them. A printed UI interval expresses its IFR validation width and bounds. Safety and hardware-valid values require separate evidence.

# Configuration variables and sources

[Stage 55](../STAGE55.md) · [VarStores](../../evidence/setup/varstores.json) · [Runtime variables](../../evidence/setup/runtime-variables.json) · [Cross-references](../../evidence/setup/xrefs.json)

An IFR buffer name and its GUID identify a configuration routing contract scoped to a FormSet. A direct EFI VarStore can encode attributes. A buffer VarStore can instead be backed by a differently named variable, a working shadow buffer, a driver's configuration state, or a conversion callback. Identical name/GUID pairs can have distinct declared sizes and should retain their individual FormSet IDs.

| Source | Original evidence | Readers, writers and limitations |
| --- | --- | --- |
| `SystemConfig` | `VS:decoded-main:ed5c8d` declares 700 bytes. `VS:decoded-main:f0870d` declares 230 under the same GUID. | `S55-SETUP-SAVE` uses a 700-byte staging path and writes EFI `Setup` after routing. Do not treat the short IFR Main declaration as the persistent data size. |
| `AodSetupStx` | `VS:decoded-main:df3009` and the SetupUtility aliases declare 800 bytes. | `S55-AOD-PCD` reads the matching name and GUID via ReadOnlyVariable2 and validates the data's own declared length on the observed route. The IFR length alone does not identify the runtime schema. |
| `AmdSetup` and `AMD_PBS_SETUP` | `VS:decoded-main:1ae0bd9` and `VS:decoded-main:d98929` declare sizes 1,648 and 384. SetupUtility also declares aliases. | CBS/PBS registration and storage references are known. Field-level routing, validation and use depend on individual paths. |
| `PmfSetupVar` | `VS:decoded-main:db6f83` declares a 341-byte EFI buffer. | PMF board DXE reads or initializes it, then projects selected fields into `$AE0`. The matching PEIM reads it through ReadOnlyVariable2. `S55-PMF-REGISTER`, `S55-PMF-APPLY`. |
| `CrbItem` and `MfgMode` | Individually named one-byte vendor variables under `c2c749af-12d6-484a-a39a-81d1c1f04eed`. | Both have verified SMM write references. Only CrbItem leads into the audited H2O profile selector. MfgMode has a separate self-healing predicate. `S55-SMM-MODES`, `S55-BROWSER-PROFILE`. |
| `OsIndications` | EFI global variable under `8be4df61-93ca-11d2-aa0d-00e098032b8c`. | The BDS reads and the capsule-bit path have separate evidence windows. The UEFI boot-to-FW bit handler remains open. `S55-BDS-OS`. |
| DynamicEx PCD `0x41284` | Namespace `7788adf0-9788-4a3f-83fa-cb512e7cf8dd`. Both v7 databases map it to local token 248, UINT32, in zero-initialized storage. | `AodPei` conditionally writes it and `AmdNbioPei` reads it. The namespace and token together identify the relationship. `V55-TJ-PCD`. |
| `$AE0` | AMD CPM lookup key and PEIM policy payload. | The PEIM adds its static table after the observed prerequisites. PMF board DXE consumes and updates that policy object. `V55-AE0`. |

The broader lookup spans all linked modules, including form-free images. SHA-256, FFS identity and offsets resolve through [modules.json](../../evidence/setup/modules.json). A matching GUID literal or operand can indicate protocol location, registration, buffer routing, or an embedded identifier. Use `paths.json` and the range hashes to separate verified consumption from candidate matches.

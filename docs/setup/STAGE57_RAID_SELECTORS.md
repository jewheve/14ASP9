# Stage 57 — Which RAIDXpert2 callback handles the selection?

**Scope review · PSCN24WW · NEEDS_REVIEW.** The byte checks and bounded projections are `OFFLINE_TESTED`. The two package lists in this driver lead to different Config Access tables. The early table used in the Stage 56 test is paired with **File Explorer**. The RAID forms are paired with a second callback that reads the proposed RAID level and computes working fields. Neither route establishes a successful installation, a menu on this laptop, a saved setting or an accepted controller operation.

[Reproducible audit](../../scripts/verify_stage57_raid.py) · [Results and per-window hashes](../../verification/stage57-raid-selectors.json) · [Review notes](../../evidence/setup/stage57/scope-reviews.json) · [Stage 56 evidence](../../evidence/setup/paths-stage56.json) · [Stage 55 registration](../../evidence/setup/paths.json)

## Identity and review boundary

The x64 module `RAIDXpert2_F50_0x00` is [PE:decoded-main:e06440](../../evidence/setup/modules.json), FFS `afd69e65-1cb3-472c-be63-0c98a2c0665c`, SHA-256 `7ecd71840f788b81d5b130243071da653b667fda66e2e01fef46639e52b6bde0`. Code and in-image addresses below are PE RVAs. A plus sign denotes a field offset from the named object. Ranges are half-open. The checked ranges map to identical PE file offsets. Catalog IDs use decoded-main offsets. The RAID forms package occupies `[0x51f84,0x59aba)` in the PE and `[0xe583c4,0xe5fefa)` in the stream. Its SHA-256 is `7f539978dd830a1fbc0a7b95be18045383ac2b9edc2628782e77f960058081ee`. Buffer nicknames and field roles below are analytical. Store names come from IFR.

### Why the earlier conclusion needs a narrower scope

The names “main” in `S55-RAID-DISPATCH`, `L56-RAID-ROUTE` and `L56-RAID-CALLBACK` are disputed. Keep the original outcomes for the exact table tested in `S56-RAID-CONFIG`. The earlier fixture supplied question ID `0x3416` to the callback at `0x30a84`. No such question occurs in its six-question File Explorer package. That test alone cannot establish which handler receives an ordinary RAID form change. The historical [lifecycle records](../../evidence/setup/lifecycle.json) and metric denominators are preserved. The query now returns this warning alongside the original records.

| Binding evidence | Early object | RAID object |
| --- | --- | --- |
| Install request and Config Access members | `0x493`, table `0x59b08` with `0x30a3c / 0x30a60 / 0x30a84` | `0x1b591`, object +0x30 with `0x194f0 / 0x197e8 / 0x19a40` |
| Package constructor call | `0x4cf` with handle from `0x59b00` | `0x1b653` with the newly returned handle |
| Forms prefix and string prefix | `0x59b80` and `0x59c80` | `0x51f80` and `0x43970` |
| Package-list GUID and [FormSet](../../evidence/setup/formsets.json) | `fe561596-e6bf-41a6-8376-c72b719874d0`, `FS:decoded-main:e5ffc8` | `aa5d54a2-59c8-458b-80d8-e41944ad1d99`, `FS:decoded-main:e583c8` |
| Result destination | `0x59af8` | object +0x48 |

At `[0x262c,0x2659)` the existing object signature can skip the call at `0x2654` to `0x1b410`. On the examined install path the code uses the same Config Access GUID with two different table pointers. The constructor at `0x33df0` skips each four-byte length prefix, assembles the package list and calls HII Database slot zero at `0x33ed1`. The early string block contains **two** consecutive packages. The checker verifies both hashes and their combined prefix length. A failing installation at `0x1b591` takes the error exit. A failed database or FormBrowser2 lookup can skip package addition. A null constructor result can reach the store at `0x1b66d`. The signature alone is insufficient evidence of a usable HII handle.

```mermaid
flowchart TD
    E["Early table at 0x59b08"] --> F["File Explorer · 6 questions"]
    B["Signature check at 0x2630"] -->|different| I["RAID install request"]
    B -->|already marked| S["Skip this install"]
    I -->|failure| X["Exit or skip addition"]
    I -->|lookups succeed| R["RAID package · 748 questions"]
    R -.->|browser dispatch unobserved| C["Callback 0x19a40"]
    C --> G["Controller selection"]
    C --> P["Physical disk filters"]
    C --> V["Array selection and level"]
    G --> U["Common return via 0x11e20"]
    P --> U
    V --> U
    U --> T["Browser state update attempts"]
    T -.-> A["Persistence and controller result unknown"]
```

## How a selection moves

The entry at `0x19a40` saves the action, question ID, type and value pointer. It checks the value and action-request pointers. Missing pointers reach `0x1b356`. Actions 3, 4 and 5 have separate paths. A type-0x0c exception also precedes normal dispatch. The following rows assume ordinary selector inputs and valid, distinct working buffers. Actions 0, 1 and 2 mean CHANGING, CHANGED and RETRIEVE.

| IFR question | Working byte and predicate | Decision in this callback |
| --- | --- | --- |
| Controller information REF `0x3010`, controller `0x3011` | `MyRCGuiConfig` +0x64. Option i+1 tests +0x66+i against zero. | Action 0 on the REF calls reset and population at `0x19cde/0x19ce3`. The selector at `0x19cb7` stores on 0/1 and returns the current byte on 2. It decrements the byte for `0x1437c`, whose entry bounds it against +0x33c and 64. |
| Array `0x3422 / 0x3441 / 0x3442` | `MyRCVirtDisks` +9, option flags +0x12+i. The first two have outer zero tests on `0x3441` and `0x3442` respectively. | All three converge at `0x1a31c`. On action 2 a zero can be copied out **before** the working byte is normalized to 1. The decremented byte goes to `0x168e0`. A further call at `0x1a2b7` distinguishes `0x3422` among these three. |
| View disk `0x3812` | `MyRCPhysDisks` +1. Outer input +0, slot flags +0x44+i. | `0x1a653` stores on 0/1. The scan at `0x1a66f` skips zero and absent slots. Action 2 returns the normalized selection. |
| Disk operations `0x3827` | Same +1. Outer input +0x2c9. Per-slot tests include state +0x184+i equal to 4 as well as absence. | The branch at `0x1a6d0` enters `0x1a597` and calls `0x15618` first. The scan at `0x1a5b1` also skips state 4. The projected scan starts after that helper. |

Here i is zero-based. The six [OneOf questions](../../evidence/setup/questions.json) contribute 192 option occurrences, three distinct 32-token sequences at `0x3dac0 / 0x3db70 / 0x3dbf0`, 224 option-local suppression tests and 128 different flag or state input questions. Each selector has values 1 through 32 and the first option carries flag 0x10. All four input series split after slot 16. Their first half uses CheckBox declarations. The second half uses Numeric declarations enclosed by `C:decoded-main:e5f3e1`, a DisableIf with a True expression. The native state comparison to 4 also appears against first-half CheckBox coordinates. Boolean normalization, resolution of references into the disabled scope, and actual rendering require browser-specific evidence.

**Controller counts.** The initialization sites at `0x68b` and `0x84d` use 18 for object +0x33c. The population loop at `[0x12208,0x123aa)` uses this bound and a separate two-byte token cursor below 0x7e. Only indices below the current +0x358 set a flag to 1, increment the byte at +0x63 and seed a zero selection with 1. Label processing continues even when the flag update is skipped. The slot record stride is 0x1380. Capacity checks, an increment at `0x246b` and a decrement at `0x38d7` are evidence that +0x358 can change. Eighteen, the cursor ceiling of 63 and the 32 declared options measure different things. No physical controller count follows from them.

**Arrays.** In the examined `0x12bec` population loop, the index starts at 1, with the token cursor at 2. A surviving first iteration would address +0x13 and the second token. It can seed selection 2. The path at `0x1a28d` separately tests +0x13 before a fallback to 1. Keep this difference visible until the producers of the reserved and populated entries are known.

**Physical disks.** In `[0x12469,0x125d8)`, a non-null slot object sets +0x44+i, increments both counts and can initialize +1. The state-5 branch writes 4 at +0x184+i and decrements +0x2c9. This distinguishes the operations count from the view count. Both later scans search forward up to 64. Exhaustion or an initial selection above 64 falls back to 1 without a second eligibility check. Synthetic inputs reaching 33 or 64 test the code boundary only. The initial +0x34c store is 22. The scan checks a broader range than this initial value.

## RAID level 0x3416

The question [Q:decoded-main:e59ba9](../../evidence/setup/questions.json) uses `MyRCVirtDisks` +1. Its outer SuppressIf tests GUI +0x4d for zero. GrayOutIf tests GUI +0x4f for nonzero. Seven separate zero tests guard the options. For the RAID object, the two-stage dispatch at `[0x19f3d,0x19f6c)` maps `0x3416` to `0x19fa3`. Actions 0 and 1 store the proposed byte and call `0x1791c`. Action 2 copies the current byte via `0x1b07d`. This is a different path from the early fixture.

The following intermediate values are sampled at `0x17ab5`, before the formatting call. D denotes the object reached via the pointer at state +0x390. V denotes the virtual-disk working buffer. Both word columns show numeric little-endian values. Their downstream interpretations are open.

| Label or input class | Input byte | GUI option flag | D +8 word | V +0x0c word | V +3 byte |
| --- | ---: | --- | --- | --- | ---: |
| Volume | 8 | +0x56 | 0x1bf7 | 0x0801 | 2 |
| RAIDABLE | 13 | +0x58 | 0x1bfb | 0x0101 | 2 |
| RAID 0 | 1 | +0x52 | 0x1bf6 | 0x0802 | 2 |
| RAID 1 | 2 | +0x53 | 0x1bf6 | 0x0202 | 2 |
| RAID 5 | 3 | +0x54 | 0x1bf5 | 0x0803 | 2 |
| RAID 6 | 11 | +0x57 | 0x1bfa | 0x0804 | 2 |
| RAID 10 | 4 | +0x55 | 0x1bf6 | 0x0804 | 2 |
| Separate internal case | 15 | No such option | 0x1bfd | 0x0101 | 3 |
| Remaining 248 byte values | other | No such option | 0 | 0 | 2 |

There is a direct source for 15. The associated-disks REF `0x3423` dispatches to `0x1a418` and branches out at `0x1a453` when its original ID differs from `0x3450`. The separate **0x3450** path can continue to the store at `0x1a519`, setting V +1 to 15 before calling `0x167b4`. There is no static question 0x3450 in this FormSet. Four conditions compare 0x3416 to 15, including an inverted test. The producer of that dispatch ID and whether the stored value later reaches the level calculation are open. Treating 15 as an eighth Create Array option would be incorrect.

## Browser handoff and remaining work

On the common exit, `0x19c8e` calls `0x11e20`. Three attempts use the exact names and sizes of the [declarations](../../evidence/setup/varstores.json). The GUI, physical and virtual pointers come from slots `0x5a500 / 0x5a510 / 0x5a4e0` and use 231, 3,412 and 6,372 bytes respectively. The code at `0x3400c` requests BlockToConfig through +0x18. With a non-null result it calls `0x33f0c`. The non-null input path uses FormBrowser2 +8 at `0x33fee` with RetrieveData false, the RAID GUID and the store name. This requests an update to uncommitted browser state. A failed attempt can be logged while processing continues. The common exit can return success regardless. No storage write, reboot retention, creation of an array or hardware acceptance is established here.

Keep `U55-DYNAMIC`, `U55-PERSIST`, `U56-RAID-GATES` and `U56-RAID-LEVEL` open. The [next review](STAGE57_RAID_ROUTING.md) follows the separate ExtractConfig and RouteConfig members at `0x194f0` and `0x197e8`, and the Create Array action at `0x1af76` to the first inner status check. The producer of `0x3450` remains open. Preserve the handler identity at each step. No on-device action is needed.

## Replay and limits

Use a fresh local directory and the repository's exact updater as data. The first two commands recreate the pinned input when the local inventory is absent. Keep all generated binary inputs local. The standalone audit writes JSON to standard output.

```sh
mkdir -p local-only
python3 scripts/extract_fd.py pscn24ww.exe local-only/WinPSCN24WW.fd
python3 scripts/prepare_handoff.py local-only/WinPSCN24WW.fd local-only/work
python3 scripts/verify_stage57_raid.py local-only/work --llvm-library /usr/lib/x86_64-linux-gnu/libLLVM-19.so
python3 tests/test_stage57_raid.py local-only/work
python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e59ba9
python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:e06440@0x19a40
```

The [suite replay](STAGE57_RAID_CONTROLLER_PROGRESS.md) documents the separate regression and dependencies. The new audit checks 6,387 opcode boundaries in the RAID forms package, 748 question headers and scope links, 1,085 conditions and 222 options. It joins the four existing packets to 747 unique questions. Only 0x3416 is absent, reflecting the historical decision IDs. Scope review adds no lifecycle credit. All counts refer to this snapshot, with no change to the Stage 56 baseline.

GNU and LLVM agree on 1,794 instruction boundaries in 32 disjoint ranges. Direct calls, RIP targets, package headers and jump-table destinations have additional checks. The narrow interpreter uses GNU operands and recomputes direct branch destinations from the module. It projects four call-free intervals, abstracting pointers and using synthetic inputs. It compares 2,268 controller cases in `[0x1226f,0x1229b)`, 1,280 cases each in `[0x1a5b1,0x1a5f1)` and `[0x1a66f,0x1a6ad)`, and all 256 byte values in `[0x17990,0x17ab5)` against explicit decisions. It does not emulate complete callbacks or firmware services. Fourteen mutation tests check rejection of incorrect package, condition, field, option and projection evidence. The two LLVM builds share implementation lineage. Matching reports do not count as independent engineering review.

The ABI references are [UEFI 2.11 HII](https://uefi.org/specs/UEFI/2.11/33_Human_Interface_Infrastructure.html), [browser and configuration processing](https://uefi.org/specs/UEFI/2.11/35_HII_Configuration_Processing_and_Browser_Protocol.html) and the pinned EDK II [Config Access](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiConfigAccess.h), [routing](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiConfigRouting.h), [HII database](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/HiiDatabase.h), [FormBrowser2](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Protocol/FormBrowser2.h) and [boot services](https://github.com/tianocore/edk2/blob/d46aa46c8361194521391aa581593e556c707c6e/MdePkg/Include/Uefi/UefiSpec.h) headers. The PSCN24WW byte checks supply the device-specific evidence.

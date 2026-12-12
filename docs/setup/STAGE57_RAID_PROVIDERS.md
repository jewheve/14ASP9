# Stage 57 · Can the RAID input find the records written by Create Array?

**NEEDS_REVIEW · PSCN24WW · Batch 7**

The apparent one-position discrepancy has a precise explanation. The output puts a header at 0x5001. The input requests **16 units beginning at 0x5000**. Under a common linear view of 512-byte units, the header starts 512 bytes into that input. The two fields line up exactly. A synthetic store reproduced this relationship in 315 cases. Neither controller completion nor persistence on this machine has been observed.

[Checked windows and counts](../../verification/stage57-raid-providers.json) · [Evidence checks](../../scripts/verify_stage57_raid_providers.py) · [Projection](../../scripts/stage57_raid_transfers.py) · [REA span checks and reproduction](STAGE57_REA_LAYOUT.md#reproduction) · [Prior selection study](STAGE57_RAID_SELECTION.md)

All addresses below are hexadecimal PE RVAs in the x64 RAIDXpert2 module `PE:decoded-main:e06440`. SHA-256 is `7ecd71840f788b81d5b130243071da653b667fda66e2e01fef46639e52b6bde0`. The [module catalog](../../evidence/setup/modules.json) and checked half-open ranges use equal RVAs and file offsets here. S means the pointer from 0x5a4a0. The terms context, object and key are analytical names. Device-specific inputs, timing and intervening changes remain unknown.

## The two pairs and the two positions

```mermaid
flowchart TD
    A["Create Array callback · 1afe7"] --> B["24e1c checks gates"]
    B --> C["2441c prepares records and count"]
    C --> D["24fcd requests payload at bounded position"]
    D --> E["252c7 requests header at 5001"]
    E -. "same logical store required" .-> F["20f33 requests 16 units at 5000"]
    F --> G["Read position at +208 and length at +20c"]
    G --> H["21034 requests payload"]
    H -. "validation still required" .-> I["Record import"]
```

The [routing study](STAGE57_RAID_ROUTING.md) distinguishes two callback-enabled links from the third reference. Its Create Array action calls 0x24e1c. The [decision study](STAGE57_RAID_DECISIONS.md) describes the cache fields. This review follows a conditional continuation. It adds no new editable option, default or supported configuration. The two output passes have independent gates and skip cases.

| Site | Data passed to 0x1c344 | Effect if the relevant path is taken |
| --- | --- | --- |
| 0x24518 and 0x24611 inside 0x2441c | Modes 1 then 2, one unit at 0x5000, context +0x188 and +0x180 | An earlier per-entry path skips absent objects, zero keys, classes 0 and 5 and parallel state 4. It changes +0x34 from T+0x3a and recomputes the first eight bytes through 0x99a8. The first AX is logged. No conditional jump tests it before that change. This differs from the header at 0x5001. |
| 0x24e9c through 0x24fcd | Mode 2, count n returned through a word, position p, +0x130 and +0x120 | The builder adds 512, rounds up to a 512-byte boundary at 0x24778, and returns the low word after a nine-bit shift at 0x24b3b. The caller rejects a missing result or zero count. It copies 0xfc00 bytes to +0x120 before passing n. The copy length alone does not give n. |
| 0x25068, 0x2518d and 0x252c7 | Mode 2, one unit at 0x5001, +0x188 and +0x180 | In the buffer at +0x150, write n × 512 as a dword at +0x0c, p as a dword at +8 and an incremented sequence at +0x30. The 0x99a8 result covers input starting at +8 for 0x1f8 bytes and is placed at the start. |
| 0x20f33 through 0x21034 | Mode 1, first 16 units at 0x5000 with +0x188 and +0x180, then the payload pair | On zero AX the pointer is reloaded from +0x150. Read a dword at +0x208 and a **word** at +0x20c. The latter shifts right by nine. The payload buffer is cleared and filled with 0xa5 before the second request. |

Here p is T[i]+0x28 plus n, with 64-bit wrap, retained inside 0x5800…0x6000 inclusive and replaced by 0x5800 otherwise. The first pass computes it at 0x24f61 and the second at 0x2518d. Agreement needs the same cursor and count. The call at 0x25027 and other intervening calls are outside the stable-data model. A failed first request can still be followed by a header attempt. The [prior return study](STAGE57_RAID_SELECTION.md#what-a-zero-from-0x1c344-means) explains how a later status can replace a running error.

**Worked boundary.** With cursor 0x5ffe and n = 2, p is 0x6000. With n = 3 it returns to 0x5800. A header byte offset of 8 becomes 0x208 in the input. The length at 0x0c becomes 0x20c. The recovered count is n modulo 128. For 126 it stays 126, for 127 it stays 127, for 128 it becomes zero, and for 129 it becomes one. The 0xfc00-byte allocation corresponds to 126 units. The exhaustive arithmetic test does not assert that all 65,536 values are produced, transferred or accepted. No request beyond that allocation was made in the byte fixtures.

## Where the context and key come from

| Decision | Observed path | Remaining condition |
| --- | --- | --- |
| Context address | 0x1d2a uses S+0x360 plus the S+0x358 index times 0x1380. A pointer is passed at 0x21ec or 0x23d7. | The two paths have separate checks. A context slot alone does not establish a device. |
| Direct kind | At 0x203c, bit 3 of S+0x4a0 selects a comparison against 0x1022 and 0xb000. With that bit clear the byte comparisons use 1 and 8. The passing branch also tests a count at 0x20cd. The store at 0x2118 assigns 0x16. | The diagnostic label referenced at 0x1171e identifies the NVMe path. Neither comparison identifies the installed hardware. |
| Fallback kind | The other branch at 0x22d6 scans four 16-byte rows at 0x389f0. The first two words are 0x1022 paired with 0x7905, 0x7916, 0x7917 or 0x43bd. Each +0x0e word is 9. A hit copies it at 0x235e. | A nonnegative return at 0x2394 and kind 9 precede the AHCI initialization call. The label at 0x2b56e corroborates the provider name. |
| Buffer aliases | 0xe71c and 0xd328 both have 0xfc00 and 0x2000 allocation requests via 0xb184. At 0x2407 and 0x2415 the context copies +0x160 to +0x188 and +0x150 to +0x180. | The latter alias connects the header buffer to the sixth argument. The fifth can be a separate mapped address. The pair must still refer to the same data. |
| Object binding | The array at S+0x370 uses stride 0xc8. At 0xda8c the saved context argument is stored at object +0x88. At 0xf314 the source is a pointer loaded via +0x7c0, with a corresponding writer at 0x107df. | At 0xb6d4 a compaction path can subtract 0x1380 from a later pointer. This prevents assuming fixed object identity across scans. |
| Attachment | The sweep at 0x9149 dispatches 0x16 to 0x10c8c and 9 to 0x2b8c8. Both compare context +6, +0x0a and +9. The latter also compares +0x0b. On a passing route 0x10e0b or 0x1cceb stores the current object in T+0x50. 0x10e1d and 0x1ccfd store the incremented low-word key. | T uses S+0x380 with stride 0x68. The parallel array at S+0x388 uses 0xa8. The stores at 0x10d88 and 0x2ba2a target that parallel record. They do not supply object +0x98. The AHCI route also depends on 0x2c108. |

At 0xf44d an object receives class 8. At 0xf33c and 0xf383 format bytes 12 and 9 select 4096 and 512 for its +0x98 word. A separate route writes class 5 or 2 at 0x2c347 or 0x2c355. A class 1 test can precede class 4 at 0x2ca01. At 0x2ca3e a masked word equal to 0x500 selects 2048, otherwise the tested dword selects 4096 when nonzero and 512 when zero. These are local producers. The [selection study](STAGE57_RAID_SELECTION.md#from-a-checkbox-to-a-working-descriptor) shows the class consumers. No physical media type or final class follows solely from these stores.

## What one provider attempt can do

```mermaid
flowchart TD
    A["1c344 validates pair, count, key and slot"] --> B{"Context word +6"}
    B -->|9| C["2b540 · AHCI"]
    B -->|16 hex| D["115d0 · NVMe"]
    B -->|other| E["Test existing BX"]
    C --> F["2b214 · lower request"]
    D --> G["110b0 · lower request"]
    F --> H{"Splitter AX zero"}
    G --> H
    H -->|yes| I["Return zero"]
    H -->|no| J{"Attempt left"}
    J -->|yes| B
    J -->|no| K["Return last low word"]
```

Only modes 1 and 2 are projected. The diagram compresses zero or more lower calls into one attempt. Mode 1 behaves like input and mode 2 like output, inferred from copy direction and command construction. A lower request is a call boundary.

| Condition | AHCI at 0x2b540 | NVMe at 0x115d0 |
| --- | --- | --- |
| Pair members | The first member is passed at 0x1c6d3 and used for full blocks and partial copies. Scratch uses object +0xa0. | The two members are passed at 0x1c694 and 0x1c687. The first goes to 0x110b0, the second supplies the copy address. Scratch uses +0xb0 for requests and +0xa0 for copying. |
| Direct path | A 512-byte unit **or class 5** bypasses splitting at 0x2b5fc and 0x2b60a. | A 512-byte unit bypasses splitting at 0x1167c. The other path checks +0xa0. |
| Partial block | Request mode 1 for one block at 0x2b67f or 0x2b808. Copy only the intersecting span. For mode 2 submit the modified block at 0x2b6fa or 0x2b862. | Corresponding first and last reads at 0x11758 and 0x1195b. Mode 2 follows the copy with 0x117dd or 0x119bc. |
| Full middle | One request to 0x2b214 at 0x2b78b. | One request to 0x110b0 at 0x118a8. This lower function can subdivide the count again. |
| Inner guard, considered directly | Adjusted key outside the bound returns 0xaa. State byte at least 2 returns 10. | The same two inner checks return 7 and 0xaa. Missing object or required scratch returns 0xe0. The outer checks can prevent these paths. |

For 4096-byte blocks, position 0x5801 and 18 units, the projection takes 7 units from the first block, 8 from a full block and 3 from the last. Mode 2 can make five lower requests. A nonzero low word stops that attempt. The 0x1c6f0 decrement allows one more visit, which reloads the current pointer and kind. Stable inputs can repeat an already completed prefix. No rollback or atomicity is inferred. An unmatched first kind can still return zero without a provider call.

**Below the fixture boundary.** NVMe takes the smaller of the requested byte product and a context-dependent cap at 0x111b8. The ordinary mode 1 and 2 command bytes are 2 and 1. A false result from 0x10f70 at 0x11258 skips 0xf5ac and 0xf628 and reaches the progress update. The word OR at 0x112b6 can lead to 0xe0. AHCI takes a different route through 0x2b364, with a separate class 5 conversion at 0x2b440. It takes the low word from 0x2ab28 at 0x2b4e2. Neither a queued operation nor physical completion has been confirmed.

## How to interpret the tests

GNU and LLVM agree on 3,452 starts in 23 windows. Of these, 1,336 overlap the previous union of 10,430. The five reports now cover 12,546 distinct RAID module/RVA pairs. [REA](../../verification/stage57-rea-layout.json) checked each new executable span and four data spans. The [40 negative checks](../../tests/test_stage57_raid_providers.py) change individual instructions, labels, table fields and projected results on disposable copies.

The [integer evaluator](../../scripts/stage57_raid_cells.py) uses bounded synthetic cells. It runs decoded operations as data. Calls to logging helpers return without changing the fixture. A separate oracle intersects byte ranges with blocks and coalesces the full middle. The 9,392 trace cases include 6,552 successful comparisons, 944 each for high-only status bits, a successful retry and a failed retry, and eight direct guard cases. The 27,375 success events are subcounts. The separate 65,536 arithmetic checks and 315 compositions bring the total to **75,243 cases**. The 1,260 fixture transfers belong to the compositions.

The synthetic byte store assumes linear, synchronous successful transfers, distinct caller and scratch memory, coherent aliases and unchanged selection. AHCI class 5 is included in trace tests only. The synthetic header contains the two fields under study. Record validation, checksums, device services, lower command execution, scheduling and power loss are outside the projection. It does not replay an array creation. The three [scope notes](../../evidence/setup/stage57/scope-reviews.json) retain U55-PERSIST, U55-DYNAMIC, U56-RAID-GATES and U56-RAID-LEVEL. Next trace the size contribution at 0x9b80, status handling below 0x10f70 and 0x2ab28, and the checks after 0x21034.

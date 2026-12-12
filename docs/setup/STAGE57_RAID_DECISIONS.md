# Stage 57 · When can a RAID setting survive the next decision?

**NEEDS_REVIEW · PSCN24WW · RAIDXpert2**
A level can pass the first check and fail the next one. A zero tag can be exported and then read as one. The reader merges the policy flags with existing state. An inner return of one can describe a size calculation before any indexed copy. These distinctions matter when interpreting Create Array or an apparent default.

[Native ranges and fixtures](../../verification/stage57-raid-decisions.json) · [REA coordinate checks](STAGE57_REA_RANGES.md) · [Scope annotations](../../evidence/setup/stage57/scope-reviews.json) · [Form links](STAGE57_RAID_ROUTING.md) · [Registration and selector evidence](STAGE57_RAID_SELECTORS.md)

The [x64 module](../../evidence/setup/modules.json) is `PE:decoded-main:e06440`, SHA-256 `7ecd71840f788b81d5b130243071da653b667fda66e2e01fef46639e52b6bde0`. Addresses below are PE RVAs. Half-open ranges and their byte hashes are in the report. The raw file offsets equal the RVAs in these windows. The [questions](../../evidence/setup/questions.json) belong to `FS:decoded-main:e583c8`. G and V stand for MyRCGuiConfig and MyRCVirtDisks. S is the object loaded from 0x5a4a0. D and B are its pointers at +0x390 and +0x398. D[i] and B[i] use strides 0x228 and 0x178. An unindexed D or B refers to slot zero. R is the record passed to the builder or reader. These names describe local roles. The analysis assumes stable object pointers between the indicated operations. It does not assume a live menu, a successful controller operation or reboot retention.

## Two uses of the same inner function

```mermaid
flowchart TD
    A["Create links 0x3411 or 0x3415, action 0"] --> B["0x17ef4 sets B+0x26"]
    B --> C["0x13044 checks dimensions and count"]
    C -->|passes| D["Save D size, set zero, call 0x1edf4"]
    C -->|fails| E["Return flag zero, still reduce classes"]
    D --> F["Check AX and size, reduce classes"]
    E --> G["Store G+0x44, apply 0x9a6c count"]
    F --> G
    G --> H["Callback sets B+0x24 from V+0x0e"]
    H --> I["0xb020 calls 0x1edf4 with output word"]
    I --> J["0x1afe7 calls 0x24e1c regardless of status"]
    J -.-> K["Device result unknown"]
```

The first call at 0x131d1 has a null output pointer. The second at 0xb04b has a word destination. The first is conditional. The callback at 0x1af85 does not test the updated G+0x44 before reaching 0x1afe2. The two uses of 0x1edf4 make it unsafe to infer creation by counting calls or success returns. The new check identifies six direct calls to 0x13044 in the GNU listing. All six store AL at G+0x44 and then call 0x9a6c. Their addresses are in `flow.paired_gate_calls`.

### The first decision at 0x13044

Let n be the count of nonzero words at D+0x1c with stride 0x10 over S+0x350 entries. Let a and b be the bytes D+0xa and D+0xb. This scan counts nonzero slots, including repeated values. It is separate from the a × b traversal below. See [0x13083,0x130df) and [0x130df,0x131c7).

| V+1 in question 0x3416 | Condition for reaching 0x131c7 | Deciding sites |
| --- | --- | --- |
| 1 · RAID 0 | n from 2 to 8, a = n, b = 1 | 0x131a7–0x131c1 |
| 2 · RAID 1 | n = 2, a = 1, b = 2 | 0x1318b–0x131a2 |
| 3 · RAID 5 and 11 · RAID 6 | n from 3 to 8, a = 1, b = n | 0x1316f–0x13189 |
| 4 · RAID 10 | n is even, n ≥ 4, a = n / 2, b = 2 | 0x13141–0x1316d |
| 8 · Volume | n from 1 to 8, no additional a or b comparison at this gate | 0x1312e–0x1313c |
| 13 · RAIDABLE | n = 1, a = b = 1 | 0x1310e–0x13129 |
| Other bytes, including 15 | Skip the size call with a zero flag | 0x13105–0x13108 |

**Counterexample.** Level 11 with n = 3, a = 1, b = 3 passes this check. If the inner function receives the corresponding descriptor 0x1bfa and reaches 0x1f0ec, it requires b ≥ 4. With three it takes the 0x54 exit at 0x1f0bb. The earlier [level producer](STAGE57_RAID_SELECTORS.md) supplies the descriptor association. This is a conditional path comparison, without an observation that the board produced this combination.

| Result or subsequent test | Effect on the examined path |
| --- | --- |
| AX differs from 1 at 0x131dc | Skip the saved-size restore and clear the flag. The inner function may already have changed D. |
| AX equals 1 | Capture the new D qword and restore the saved one at 0x131fc. A computed size below 0x32000 clears the flag. |
| Computed size ≥ 0x32000 | A saved value below 0x32000 is raised to that minimum. A saved value above the computed size is reduced to the computed size. In-range values remain. See 0x13254, 0x132ec and 0x13322. |
| V+3 equals 1 on the passing path | Replace the tentative flag with AL from 0xacdc at 0x13490. Its full eligibility policy is open. |

### Why the links can change

At [0x134a4,0x13549) the code iterates a × b entries regardless of the earlier pass or fail. Each selected word goes through 0x28908, a stride-0x68 table at S+0x380 and a pointer at +0x50 to a class dword at +0x80. The five distinct classes 1, 2, 3, 4 and 8 each contribute at most one. An unrecognized class supplies a penalty of four. At [0x13549,0x135d6) the byte at G+0x50 is zero exactly when the observed set contains one recognized class and nothing else. Empty, mixed and unknown inputs give one. The class names and availability of valid input records remain unresolved.

The separate 0x9a6c counter starts at index one. For a stable N = dword S+0x338 in 0–254 it counts D[1] through D[N] whose +8 word is one of 0x1bf5, 0x1bf6, 0x1bf7, 0x1bf9, 0x1bfa, 0x1bfb or 0x1bfd. It uses a 16-bit subtraction and mask 0x177. At 0x17f91 a count at least N clears G+0x44, including N = 0. A zero final byte leads to resets at 0x17fa6. The byte index and dword limit have different widths. The actual bounds and allocation of D remain open. The scan range here does not establish valid slots on the laptop.

In the [IFR conditions](../../evidence/setup/conditions.json), G+0x44 is question 0x6d and G+0x50 is 0x79. With the common 0x76 gate open, a zero 0x6d grays surviving links. A zero 0x79 favors the two callback links. A one favors the other reference, 0x0009. V+3 equal to three separately suppresses 0x3415 and 0x0009. Browser refresh timing and the treatment of V+3 as a CheckBox remain unresolved.

## What the inner result can mean

The [audit](../../scripts/verify_stage57_raid_decisions.py) follows both sides of direct branches, treating calls as returning. It finds 16 incoming edges to 0x20900 in [0x1edf4,0x20914) and eight to 0x1ede0 in [0x1e620,0x1edf1), including fall-through. Each body has one return. An edge count measures structure. It cannot establish that each path is feasible.

| Selected path | Decisions and effects | Result sites |
| --- | --- | --- |
| D+8 equals 0x1bfd | 0x1ee3b calls 0x1e620. The caller forwards its result through 0x20900. The helper clears a supplied output word. It checks S+0x2d4 against N and requires dimensions 1 × 2. | Full case 0x2e at 0x1e688, shape failure 0x53 at 0x1eddb |
| Two source records | Subtract one in 16 bits from D+0x1c and D+0x2c, clear the source words, then check each adjusted index in 1…N. Both B[i]+0x18 words must be 0x200 or 0x201. Both 0xb3f8 results must be zero. | Index failure 7, state failure 0x2a, helper failure 0x4d at 0x1edb4, 0x1e790 and 0x1ed91 |
| Selected order | The larger D[i] qword comes first in B+0x4c and B+0x4e. A tie puts the second input first. Existing nonzero link words on either source take the 7 path. | 0x1e809–0x1e81c and 0x1e8e0–0x1e904 |
| Alternate size path | At 0x1e9b9 a zero request uses the first selected size rounded down to a multiple of 8192, sets B+0x18 to 0x200 and returns 1 before the record copies. A nonzero request must equal the unrounded size to continue through alignment. | 0x1ea01 and 0x1ea56 |
| Alternate later path | Further checks can return zero. Where the copies are reached, copy D and B into indexed slots, publish an index when requested, OR 8 into the indexed B+0x26, mark the two source descriptors, increment counters and forward the result from 0x24e1c. | 0x1ed82, 0x1ec78, 0x1eca3, 0x1ed0a, 0x1ed74 |
| Other descriptors | Selected early checks cover the slot limit, referenced state, second limit, dimensions and size. The earlier 0x1f970 size write can return 1. A zero slot at 0x1fec5 jumps to the common output path. An original zero size at 0x1fff5 can return 1 before the copies. | Examples include 0x58, 0x4b, 3, 0x53, 0x57 and 0x54. See 0x1f998, 0x20043 and 0x2083d for distinct returns. |
| Ordinary indexed copies | 0x20118 and 0x2013c copy D and B. S+0x2d4 increments before a conditional allocation whose failure returns 0x30. Another pair can be copied at 0x201d6 and 0x201fa. One path calls 0x24e1c and 0x23314 before publishing the output word and returning 1. | 0x2014d, 0x2019b, 0x2079a–0x2083d |

The copy interpretation follows 0x363b0 through the same-pointer shortcut and 0x365f8. On aligned nonidentical slots with destination above source the latter copies descending qwords, including the two cache fields. The size-only label concerns the return before indexed copies. There are earlier writes even on those paths. No rollback or atomicity is assumed.

## One tag, three different treatments

The immediate reads of B+0x26 at 0x17ffe and B+0x24 at 0x1afc6 supply calls to 0x4af4. The ordinary inner path also reads the tag at 0x200c2 for that helper. These uses alone give no policy effect. The following consumers go further.

```mermaid
flowchart TD
    A["B slot, tag +0x24 and flags +0x26"] --> B["0x266f8 translates tag"]
    A --> C["0x23f78 builds R"]
    C --> D["R+0x110 tag, R+0x80 flags"]
    D --> E["0x24e1c conditionally calls 0x1c344"]
    E -.-> F["Storage and later input unknown"]
    F -.-> G["0x20e34 examines a separate buffer"]
    G --> H["0x23420 imports a record"]
    H --> I["B slot, zero tag becomes 1, flags merge"]
    I -.-> J["0x168e0 can format a selected slot"]
```

1. **Count.** After AX equals 1, 0xb020 tests the returned slot's D[i]+8 at 0xb0a6. Value 0x1bfd skips the two call loops. Other values can reach 0x266f8 at 0xb0ef and 0xb141. The latter helper checks the index against N, loads B[i]+0x24 and computes the table below. At 0x267e4 it also computes a 16-bit count minus one. No physical sector size is established by that calculation.
2. **Output.** At 0x24e1c, a nonzero S+0x31c or a zero AX from 0x221e4 leads to 2. When S+0x442 is nonzero, a result other than 1 from 0x23d30 is forwarded. The path through 0x2441c checks 0x221e4 again and needs a buffer. The loop at 0x24a0b limits the record count and slot, skips zero first dimensions and type 0x1bf8, and calls 0x23f78 for a primary and optionally a linked slot. The builder writes marker 0x25bd and sets R+0x110 to the zero-extended tag. A non-null buffer with a nonzero returned count can proceed to a conditional 0xfc00-byte copy and the call at 0x24fcd. A nonzero AX there selects 2 in the running result. Later processing is outside this slice.
3. **Input and display.** On a separate path 0x20e34 prepares a buffer, calls 0x1c344 at 0x21034 and leaves on nonzero AX. The comparisons at 0x210ab and 0x210c6 precede the record walk. The start uses a word at buffer +0x2c. A marker of 0x25bd and additional tests precede the primary and linked calls at 0x21267 and 0x212ce. In 0x23420, a selected index equal to N sets S+0x31c to 1 at 0x23546, a potential later gate on output. Otherwise 0x235d9 reads only the low word of R+0x110. At 0x23609 a zero becomes 1. The input buffer's origin and persistence of any particular output remain open.

| Tag | IFR source and label | Count at 0x267b1 | Output → imported tag | Direct label table |
| --- | --- | ---: | --- | --- |
| 0 | 0x341f blank, option flag 0x10 | 128 | 0 → 1 | Unknown |
| 1 | 0x340f flag 0x10, also 0x341f | 128 | 1 → 1 | 64KB |
| 2 | Both | 256 | 2 → 2 | 128KB |
| 3 | Both | 512 | 3 → 3 | 256KB |
| Other words | Outside these options | 0 | Low word retained | Outside the four inspected labels |

The [policy questions](STAGE57_RAID_ROUTING.md) supply masks 8 and 4. In [0x2412c,0x24159) they set bits 31 and 30 of R+0x80 respectively. The operations preserve existing bits. At [0x23762,0x23786) a negative signed dword and bit 30 respectively OR 8 and 4 into B[i]+0x26. Even an input record with both bits clear leaves pre-existing working flags intact in this interval. The alternate 0x1ed0a OR can set the read bit after the copy regardless of its prior state. Neither the isolated tests nor these writes establish the actual starting values of all records.

### Display names and level 15

The display helper 0x168e0 checks its byte index against N and 64. It calls 0xa43c at 0x16b38 with a local level destination. That decoder uses D[i]+8 and the two dimensions. The table shows the inspected output strings, separate from the seven IFR options. The display branch at 0x16df2–0x16e05 skips the four-entry tag lookup for type 0x1bf9 or decoded level 15. The tag labels come from pointers at 0x3dc70. Separate tests at 0x16fb0 and 0x1706c select policy text tokens from the working bits.

| D[i]+8 | Dimension rule | Level and text |
| --- | --- | --- |
| 0x1bf5 | a = 1, otherwise | 3 RAID5, 5 RAID50 |
| 0x1bf6 | b = 1 | 1 RAID0 |
| 0x1bf6 | b = 2, a = 1 or other | 2 RAID1, 4 RAID10 |
| 0x1bf6 | Other b, a = 1 or other | 6 RAID1N, 7 RAID10N |
| 0x1bf7, 0x1bf8, 0x1bf9 | Direct | 8 Volume, 9 ATAPI, 10 Non-RAID |
| 0x1bfa | a = 1, otherwise | 11 RAID6, 12 RAID60 |
| 0x1bfb, 0x1bfd | Direct | 13 RAIDAble, 15 RAIDTIER |
| Unmatched | Fallback | 0 Unknown |

This supplies an internal name for the split at 0x1ee32. Level 15 has no option in question 0x3416 and fails the first shape gate. The presence of the name does not establish availability on this board.

## Reproduction and limits

[Replay instructions and tools](STAGE57_REA_RANGES.md#reproduction) · [Decision audit](../../scripts/verify_stage57_raid_decisions.py) · [Scalar projections](../../scripts/stage57_raid_projection.py) · [Negative tests](../../tests/test_stage57_raid_decisions.py)

There are 5,078 GNU/LLVM instruction starts in 25 windows. The audit checks 313 direct calls and 623 relative branches against displacements and listing boundaries. The previous union has 2,700 starts, 405 shared. Adding 4,673 gives 7,373 distinct starts. These are starting addresses, without recovery or lifecycle credit.

The 298,397 scalar cases sum 30,912 level and dimension inputs, 321 class vectors, 3,048 count decisions, 65,536 type words, 65,536 tag words, 65,636 record outputs, 65,936 paired field projections, 512 index pairs with limits, 100 alternate sizes, 600 probe cases and 260 display cases. Each word sweep exhausts one dimension. The combined tests sample other dimensions and nonzero seeds. The model treats memory operands as named cells, supplies synthetic call results at specified boundaries and omits intervening calls. It interprets selected operations with GNU operands. LLVM checks boundaries. REA checks mappings. None replaces independent semantic review. All 34 decision mutations were rejected.

**Next checks.** Trace the producer and lifetime of S+0x338, S+0x350 and the class inputs at 0x134ef. Verify 0xacdc and the distinction between the zero-size and indexed returns at the other callers. Follow the origin of the input at 0x20e34 and the outcome after 0x24fdc. Determine whether the same record can return to the same slot and whether other code clears or changes the flags. Keep the origin of 0x3450, browser behavior, live board support and retention unresolved. No setting is recommended for use. No firmware, controller or disk operation was executed.

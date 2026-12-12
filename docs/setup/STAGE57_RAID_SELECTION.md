# Stage 57 · What changes when the user applies a disk selection?

**NEEDS_REVIEW · PSCN24WW · RAIDXpert2**

A shared checkbox byte can affect two different counts. The form checks 64 positions. The path that builds the current selection starts with a limit of 22. The catalog declares 32 positions in each physical family. An enabled link alone cannot establish which keys the next calculation uses.

[Checked ranges and cases](../../verification/stage57-raid-selection.json) · [HII cross-check and reproduction](STAGE57_REA_HII.md) · [Query annotations](../../evidence/setup/stage57/scope-reviews.json) · [Earlier decision tables](STAGE57_RAID_DECISIONS.md)

The [x64 module](../../evidence/setup/modules.json) is `PE:decoded-main:e06440`, SHA-256 `7ecd71840f788b81d5b130243071da653b667fda66e2e01fef46639e52b6bde0`. Native sites are PE RVAs. The report records half-open windows and SHA-256 values. The raw offsets match these RVAs. All question numbers below belong to `FS:decoded-main:e583c8` in the [catalog](../../evidence/setup/questions.json). The [conditions](../../evidence/setup/conditions.json) describe the static forms. Browser execution, board support and persistence remain open.

G, P and V stand for MyRCGuiConfig, MyRCPhysDisks and MyRCVirtDisks. S is the pointer from 0x5a4a0. T, D and B are analytical names for the pointers at S+0x380, +0x390 and +0x398. Their strides are 0x68, 0x228 and 0x178. A missing index means slot zero. This study assumes stable pointers and returning calls unless a result or change is specified.

## The selection has three boundaries

```mermaid
flowchart TD
    A["Select Physical Disks · 3412 or 3419"] --> B["18304 filters availability"]
    B --> C["13e0c counts P+44 up to S+350"]
    C --> D["G+4c · enough available"]
    E["5200 or 5300 family · P+84"] --> F["13618 counts 64 positions"]
    F --> G["G+4a · count rejected"]
    D --> H["Apply link conditions"]
    G --> H
    H -.-> I["Action 0 on 341a, 341b or 341c"]
    I --> J["173ec packs selected T words into D"]
    J --> K["Size calculation and 13044"]
    K --> L["G+44 and G+50 · Create link inputs"]
```

Diagram addresses, field offsets and IDs are hexadecimal. Counts are decimal. A dotted edge requires actual browser dispatch. The Apply references target form 0x210. Common conditions suppress them when 0x75 is zero or 0x73 is one. These are G+0x4c and G+0x4a. They differ from the [Create Array predicates](STAGE57_RAID_ROUTING.md).

| Source | Observation | Consequence |
| --- | --- | --- |
| 0x673–0x6e4, repeated at 0x835–0x8a6 when the masked comparison at 0x82a matches | S+0x338 receives 48. S+0x34c and S+0x350 each receive 22. | Three distinct dwords. No assumption of equality after other writers or external calls. |
| 0x1480, allocation paths at 0x1987, 0x19e7 and 0x1aa7 | A null pointer leads to requests of 0x8a00, 0x5e00 and 0xd00 bytes. These hold 64 D, 64 B and 32 T strides respectively. A returned null goes to the error path. | On fresh success 0x34fc4 calls the clear helper 0x36458. Existing non-null pointers skip those allocations. The initial clear cannot establish the contents of a reused slot. |
| 0x18169 and 0x1791c | The little-endian dword at V+1 initially supplies bytes 1, 0, 2, 2. The level helper writes 2 to V+3 and has a separate 3 path. | The code writes and the [IFR level option flags](STAGE57_RAID_SELECTORS.md) describe different events. The actual starting selection is unresolved. |
| 0x18304 from 0x1a1b9 or 0x1a1cc on action 0 | With a non-null T[i]+0x50 pointer, two tests at 0x18345 and 0x1836c can independently clear P+0x44+i and decrement P[0]. | 0x13e0c recounts bytes equal to 1 over S+0x350. It does not simply copy P[0]. |
| 0x13618 | Count exactly-one bytes over 64 positions from P+0x84. The second sweep compares T[i]+0x10 for selected entries. Zero leaves the reference unset until a nonzero value is seen. | G+0x4a holds the count veto. G+0x4b is one on completing the comparison, zero on a mismatch. No direct 0x74 condition input was found in this FormSet. |

The 64-position comparison is an instruction bound. The fixtures for that sweep use a synthetic table with room for the whole sweep. Which entries are initialized and reachable on a device is unknown. The earlier 0x9a6c counter considers D[1] through D[N] for N = S+0x338. The compatibility loops below stop before N.

| V+1 | Minimum available for 0x75 = 1 | Selected counts giving 0x73 = 0 | Apply dimensions a × b for k packed keys |
| --- | ---: | --- | --- |
| 1 · RAID 0 | 2 | 2–8 | k × 1 |
| 2 · RAID 1 | 2 | 2 | 1 × k |
| 3 · RAID 5 | 3 | 3–8 | 1 × k |
| 4 · RAID 10 | 4 | 4, 6, 8 | floor(k/2) × 2 |
| 8 · Volume | 1 | 1–8 | k × 1 |
| 11 · RAID 6 | 4 | 4–8 | 1 × k |
| 13 · RAIDABLE | 1 | 1 | 1 × 1 |
| Others | Never in this check | None | No new dimensions on the nonempty fallback at 0x17545 |

**A narrower RAID 6 conclusion.** Three entries pass the first shape check in [batch 5](STAGE57_RAID_DECISIONS.md). With a stable three-entry selection they fail the Apply count at 0x136e6. Four is also the minimum available at 0x13e82. This constrains the example's applicability before the later inner check. It does not establish whether another caller arrives with three.

## From a checkbox to a working descriptor

The following table starts at the high-ID dispatch at 0x1aff6. It assumes that the outer callback checks passed. Actions 0 and 1 have an incoming value. Action 2 retrieves a byte. Index i runs from 0 to 31 in each group.

| Base IDs | Actions 0 and 1 | Action 2 and follow-up |
| --- | --- | --- |
| 0x5000, 0x5100 | 0x1547c normalizes any nonzero input to 1 at P+0x84+i. Recount 64 exact ones at P+3. Update the other P+0x104 slots using the original byte equal to 1 and a positive count. | Read P+0x84+i. |
| 0x5200, 0x5300 | Write the byte unchanged at 0x1b0c2 or 0x1b188. | Read the same byte. Both write and retrieval then reach 0x13618, 0x13044 and 0x9a6c. This path can recalculate flags before Apply packs a new D. |
| 0x5400 | Write unchanged and call 0x183cc with the decremented V+9 byte. | Read P+0x84+i. Effects of 0x183cc remain open. |
| 0x5500 | Only action 0 calls 0x1547c. Action 1 leaves this slice without the write. | Read P+0x84+i. |
| 0x5600 | Write unchanged to **V+0x52+i**. | Read from V. These 32 separate questions are excluded from the 192 physical aliases. |

The three Apply IDs map to 0x1af63 through the tables at 0x1b3e4 and 0x1b394. Only action 0 calls 0x173ec. At 0x1742b it clears 16 × S+0x350 bytes at D+0x10. The loop also stops at a table displacement of 0x1a00. For each P+0x84+i equal to 1 it appends the first word of T[i] at D+0x1c with stride 16. A skipped position writes zero at the current destination without advancing it. A fresh Apply can therefore repopulate the words cleared in the earlier alternate size path. No automatic restoration between every pair of calls is established.

For example, positions 0, 2, 21, 22 and 31 with synthetic keys i+1 yield five checked bytes in the full count and just three packed keys, 1, 3 and 22, when the initialized scan limit is used. With no selections the path clears both dimensions and G+0x44. A first key whose 16-bit decrement is at least S+0x34c takes the 0x2a exit. The callback returns to its common path after the call.

The lookup at 0x28908 compares the word against T entries in order. A hit returns the first index and updates 0x5a4b8 from T[i]+0x50. A miss reaches 0x28976 and returns the low word of S+0x34c after a logging call. No class is assigned to missing records here.

| Class dword at the object reached via T[i]+0x50, offset 0x80 | P+0x184+i from 0x124ac | Further interpretation |
| --- | ---: | --- |
| 1 or 3 | 2 | Ordinary tag branch |
| 2 or 4 | 1 | Ordinary tag branch |
| 5 | 4 | Outside the five recognized classes in the G+0x50 reduction |
| 8 | 5 | A selected byte equal to 5 sets the local flag at 0x17495 |
| Other or absent | No assignment in this slice | A retained byte may matter |

On the passing Apply path, at least one such 5 selects 0x0303 at V+0x0e, otherwise 0x0101. This changes both cache tag fields. It is separate from the G+0x50 reduction, which follows each packed key through 0x28908. No physical media type is inferred from the class numbers.

## Why the displayed size can differ by one

```mermaid
flowchart TD
    A["Apply · 173ec"] --> B{"V+152 is zero"}
    B -->|yes| C["17647 uses D after the probe"]
    B -->|no| D["Use existing byte count"]
    C --> E["17288 rounds up for display"]
    D --> E
    F["Array Size · 3414"] --> H{"V+15a is zero"}
    H -->|yes| I["17d22 checks AX and rounds down"]
    H -->|no| J["Multiply by the selected scale"]
    E --> K["13044 checks shape and capacity"]
    I --> K
    J --> K
    K --> L["Caller applies separate count veto"]
```

Question 0x3414 is an eight-byte Numeric at V+0x15a, range 0 through 2⁶⁴−1 and step 0. The byte count is at V+0x152. Unit question 0x3417 is at V+4. Its sole option is 2, MB, with option flags zero. Its presence does not establish which value the browser selects. Both controls are suppressed by 0x76 = 0 or 0x109 = 3 and grayed by 0x78 = 0. The option itself is suppressed by 0x103 = 0. The level helper writes values outside the boolean domain of 0x109. Browser treatment remains open.

| Site | Decision and working result |
| --- | --- |
| 0x1a0af and 0x1a0f0 | Actions 0 and 1 copy a qword then call 0x17cac, or copy a unit byte then call 0x17288. Action 2 reads the qword. Unit retrieval can also rewrite V+4 and refresh the number. |
| 0x1a102–0x1a140 | For unit 1 or 2 with V+6 zero, set V+6 to 1 and use 2. For 3 with V+7 zero use 2. For 4 with V+8 zero use 3. One fallback per visit. |
| 0x17647 | For zero byte total, clear D size and call 0x1edf4 with both arguments zero. The next calculation uses the returned D qword shifted left nine without checking AX. Otherwise start from the existing byte count. Shift right nine into D. Refresh rounds up. |
| 0x17d22 | For zero numeric input and a valid first key, clear D size and make the same call. AX = 1 supplies D shifted left nine, otherwise use zero. Divide downward for the numeric field. A nonzero numeric input uses multiplication. A second key check can zero D before the gate. |
| 0x131d1 | Save D size, zero it and probe. Only AX = 1 restores the saved size. A result below 0x32000 fails. An in-range request is retained. A smaller request is raised to the minimum. A larger one is reduced to the computed bound. |
| 0x132be, 0x133f9, 0x13445 | At the minimum with unit 2 the stored pair is 105 and 105,000,000. At the upper clamp the code rounds the scaled size up and stores the rounded product. D remains in its own count units. |
| 0x176bd and 0x17ea4 | On the examined veto paths Apply clears the byte total and formats zero. The numeric path also clears V+0x15a. The earlier or later callers may change either field. |

The four internal scales are 1,000, 1,000,000, 1,000,000,000 and 1,000,000,000,000. Other unit bytes take unscaled paths. Computations use truncated 64-bit additions, shifts and products. The ceiling expression adds scale minus one before division and can wrap. The tested integer fixtures include boundary values. They do not establish additional selectable units or a physical sector size.

**Worked comparison.** Supply a synthetic D result of 204,800, AX = 1 and unit 2. The left shift yields 104,857,600. Apply displays 105 while the zero-input calculation displays 104. Each retains 104,857,600 before the subsequent gate. A separate lower clamp with a saved zero instead stores 105,000,000 and displays 105. The three outcomes came from separate fixtures.

## Compatibility when V+3 equals one

The conditional call at 0x1348b replaces the provisional flag with AL from 0xacdc. Dispatch entry 0x3418 can copy an incoming byte into V+3 at 0x1a092, but this FormSet has no such static question. A live source of one remains unresolved.

1. The helper decodes slot zero with 0xa43c. It visits a × b words. Zero dimensions skip that walk. For each word, 0x28908 resolves a physical index.
2. At 0xa960, slots 1 through N−1 with a nonzero B[i]+0x22 are skipped. A D[i]+0x0c byte strictly between 0 and N redirects the slot. Each valid physical index receives a bit for the decoded level. Different nonzero masks seed conflicts. A single ordered sweep marks all valid members of a group containing a conflict or a missing index. An earlier group is not revisited.
3. A flagged index rejects the request. At 0xad82 a separate scan takes the first containing slot without those skip or redirect rules. Its level, or zero on no hit, must equal the requested level.
4. At 0xae28 the filtered and redirected view returns. For each matching group an unredirected slot needs B[i]+0x18 = 0x200. Type and both dimensions must match. Every requested word must occur somewhere in that group. A hit is reusable. This is inclusion with repeated searches.

Two counterexamples are retained. Request (1,1) can pass against (1,2) in the matching fixture. The reverse fails. With known keys 1,2,3 and groups (3,2), (2,1), (1,4), missing key 4 marks key 1 late. Reversing the groups propagates the flag to key 3 in the same sweep. These examples assume the synthetic descriptors. No controller has been observed producing them.

## Record buffers and return values

```mermaid
flowchart TD
    A["24e1c checks S+31c and builds records"] --> B["24fcd · mode 2 · payload pair"]
    B --> C["2501c passes buffer to indirect call"]
    C --> D["252c7 · mode 2 · second pair"]
    D --> E["25319 updates cursors and counters"]
    E --> F["Optional final status from 23e38"]
    G["20f33 · mode 1 · second pair"] --> H["21034 · mode 1 · payload pair"]
    H --> I["Input checks and record walk"]
    I -.-> J["S+31c can veto later output"]
    J -.-> A
```

The two paths share buffer roles. A write followed by a matching read has not been established. The following sites narrow the [previous handoff](STAGE57_RAID_DECISIONS.md).

| Site | Observation and limit |
| --- | --- |
| 0x23da, 0xd409 and 0xd4dc | For one initialization route, 0xb184 takes sizes 0xfc00 and 0x2000, with companion destinations +0x130 and +0x160. Returned pointers go to +0x120 and +0x150. After the status check, 0x2407 and 0x2415 copy +0x160 and +0x150 into +0x188 and +0x180. Association with any specific later context is conditional. |
| 0x20f33 and 0x21034 | For a selected object the context is at +0x88. Mode 1 first uses the +0x188/+0x180 pair with 16 and 0x5000. After a zero low-word return, the next count and position come from the word at buffer +0x20c shifted right nine and the dword at +0x208. The +0x120 buffer is cleared, then filled with 0xa5 over 0xfc00 bytes before using +0x130/+0x120. A nonzero second return leaves the path. |
| 0x1ebb, 0x21180, 0x23546 | One initialization path writes zero at S+0x31c. An input dword at buffer +0x30 above 0xfc00 sets it to one before the marker loop. A shorter input skips that assignment. The import limit at 0x2353d can independently set one. A nonzero word selects result 2 at 0x24e53. |
| 0x24edd and 0x25044 | Both loops use S+0x34c. Two 16-bit state tests skip exactly 4 and 6. A zero key skips the corresponding call. In the first loop a null object or context takes the early end of that pass. The second loop skips null objects. |
| 0x24fcd and 0x252c7 | Mode 2 first uses the payload pair after a 0xfc00 copy. The second pass writes the count shifted left nine at header +0x0c, a bounded cursor at +8 and an incremented sequence at +0x30. The 0x99a8 result goes to the header start. The second call uses the other pair with 1 and 0x5001. These coordinates differ from the 0x5000 input. |
| 0x25319–0x2536b | For nonzero table keys the word count increments T[i]+0x28. Keep the 64-bit sum if it lies in 0x5800…0x6000 inclusive, otherwise use 0x5800. Increment T[i]+0x30. This loop does not require an individual zero return. |
| 0x24fdc, 0x252d6 and 0x25379 | The running result starts at 1. A nonzero AX at either call selects 2. Zero does not erase an earlier 2. The second pass reuses the saved-result cell for 0x99a8 and saves EDI again at 0x252f4. If S+0x442 is nonzero and 0x23e38 returns a low word other than 1, that word replaces the result, including zero. |

### What a zero from 0x1c344 means

For modes 1 and 2 the projection starts at 0x1c45f with the arguments, BX = 0 and the attempt count of two from the prologue. Both supplied pair members and a nonzero count are required. The low word of the key minus one indexes T. This differs from the word search in 0x28908.

| Condition in this slice | Result |
| --- | --- |
| Missing pair member or zero count | 1 |
| Adjusted key outside S+0x34c, entry byte +0x38 at least 2, or missing object +0x50 | 0xaa, 10 or 0xbb respectively |
| Context word +6 equals 9 or 0x16 | Call 0x2b540 or 0x115d0 respectively. Zero AX returns. A nonzero result can cause a second attempt. |
| Other context word on first visit | The branch at 0x1c655 reaches the initial zero BX test without either provider call. |

The last row is a counterexample to treating zero as proof of work. The 256 provider fixtures contain 48 synthetic calls and 32 zero returns without a call. These counts are fixture properties. Actual context types, call outcomes and operation semantics require further evidence.

## Verification boundary and next review

[Selection audit](../../scripts/verify_stage57_raid_selection.py) · [Integer fixtures](../../scripts/stage57_raid_cells.py) · [Mutations](../../tests/test_stage57_raid_selection.py) · [Suite and replay](STAGE57_REA_HII.md)

GNU and LLVM agree on 4,443 instruction starts in 41 windows. The previous union contains 7,373 starts, of which 1,386 overlap. Adding 3,057 yields 10,430 unique module/RVA pairs. REA checks all new spans. The 169,809 comparisons comprise 954 selection cases, 25,415 form and callback cases, 10,115 size cases, 1,619 compatibility cases, 256 provider cases and 131,450 input/output cases. The latter include two tests for each of 65,536 state words. The three worked examples run as supplementary positive controls in the mutation test. Case counts exclude subset counters and do not measure function recovery.

The projections use a restricted set of GNU integer operands, scratch cells, explicit stops and a step limit. No firmware code runs. The nested lookups and comparisons use synthetic descriptors. Call sites for logging and formatting are treated as returning without changing fixture data. Clear, probe, gate, counter, provider and final results have explicit fixture behavior. A successful model does not establish full instruction semantics, pointer lifetimes or a path on this laptop. The fresh allocation observations do not settle whether reused B records are cleared before the OR operations.

Continue from 0x1c69c and 0x1c6df to identify what the two providers do with the separate buffer pairs. Check the provenance of context +6 and +0x88, possible changes to the bounds, and the order of 0x173ec relative to any 0x1bfd size call. Preserve U55-DYNAMIC, U55-PERSIST, U56-RAID-GATES and U56-RAID-LEVEL. No supported customization, lifecycle promotion, disk operation or board test is claimed.

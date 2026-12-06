# Stage 56 checkpoint 11 — Cloud option selection and retirement

BdsDxe uses the same original description in its duplicate scan, launch dispatch and one option-maintenance branch. The maintenance branch has its own named Setup read, separate from the three previously verified option producers. [Native ranges and data checks](../../evidence/setup/paths-stage56.json) · [Checkpoint 7 producers](STAGE56_BATCH7.md)

## Launch path

| Original boundary | Decision |
| --- | --- |
| `0x232c8` duplicate scan | Read the global `BootOrder` variable through `0x1cd6c`. Use each UINT16 entry to format `Boot%04x` and pass it and the global variable GUID to the boot-option protocol's `+0x60` member. A nonnegative decode result exposes the description at object `+0x80`. An exact title match sets the duplicate result and can return its index. |
| `0xad20` boot option launch request | Require a supplied nonnull object with signature `HBLO`. Type 1 selects `0x8e24` and the routine retains the original object. |
| `0x91d4` launch title check | Compare its `+0x80` description to the original UTF-16 `Reinstall Windows from Cloud` at `0x35fe8` using `0x11074`. Exact case-sensitive equality branches to `0x9507`. A different title continues at `0x91f0`. |
| `0x9507` Cloud request | Continue into the already verified H2O confirmation and conditional CbmrApp path. |

The duplicate scan and launch dispatch both use the title written by the published BDS registration path and the original description field of their respective boot objects. The evidence reaches the selected-object consumer. The board menu and the producer that supplies this launch request from a supported UI remain open. [Option writes](STAGE56_BATCH7.md) · [Confirmation and native fallback](STAGE56_BATCH8.md)

## Separate removal path

The BDS path at `0x1befa` calls the maintenance scan `0x1b07c`. It reads BootOrder and generated Boot variables using the allocating reader. The scan processes wider boot-option maintenance. Reaching the Cloud-specific path requires earlier parsing and device-path predicates followed by the exact title match at `0x1b85d`. Several branches reach this match from different device-path outcomes.

The Cloud branch sets the requested size to 700 and supplies the original Setup name, GUID `a04a27f4-df00-4d42-b552-39511302113d` and a distinct caller stack buffer. In this scope the byte at `[RBP+0x3f3]` is exactly `Setup +0x293` from the buffer base at `[RBP+0x160]`. A zero supplied byte sets the flag and a nonzero byte clears it. The caller branches on that byte independently of the reader return. A service error that leaves the buffer untouched supplies no evidence of a known byte on the real path.

When the flag is set, the helper `0x1d3d4` gets the current option number, BootOrder buffer and live byte count. It removes the first matching UINT16 index and adjusts the length by two. It also submits the generated `Boot%04x` name with attributes 7, a zero length and null data at `0x1d465`. The enclosing scan can later submit the remaining `BootOrder` at `0x1b235`. The results of these separate firmware variable service calls may differ. Reboot retention and actual menu disappearance remain open.

## Replay and resumption

The new bounded native instruction cases cover exact, case-varied and unrelated titles, the supplied cleanup byte under success, warning and error returns, list compaction at front, middle and tail, the missing index and the original null payload at the deletion boundary. The fixture stops at the variable service boundary. It does not run Lenovo recovery, firmware updates or target writes. [Native replay](../../verification/stage56-checkpoint11-setup.json) · [Unified replay](../../verification/stage56-checkpoint11-suite.json)

Resume at BDS `0xad20` for the actual producer of the selected object. The `0x1befa` scan and `0x9507` consent branch supply independent joins for boot maintenance and launch. Trace the boot-option protocol method owner and the data delivered to CbmrDriver and the text renderer, retaining `U56-APP-ENTRY` until the supported board context is verified. [Application entry records](../../evidence/setup/app-interfaces.json) · [Open lifecycle](../../evidence/setup/lifecycle.json)

# Stage 57 review priorities

RAIDXpert2 and AMD CBS account for **1,204 of 2,107** questions without scoped lifecycle evidence and **1,348 of 1,852** catalogued IFR conditions. Start there for broad settings coverage. For cross-module call identity, begin with `SetupUtility` and `BdsDxe`. Together they account for **694 of 1,831** distinct analyzer stops. Use these counts to choose a review batch. Firmware behavior still requires evidence for each path.

## Cross-module review

The table shows the six modules with the most distinct stops, plus five modules already relevant to the AOD, CBS, PBS and setup-menu handoffs. The variable column counts candidate call tuples in the same module. Use it to find overlapping review work at module level. A stop and a candidate are separate records.

| Module | Module ID | Distinct stops | Direct calls | Indirect calls or branches | Unresolved reads or writes | Other stops | Variable candidates |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| BdsDxe | `PE:decoded-main:13ac30` | 360 | 134 | 67 | 151 | 8 | 23 |
| SetupUtility | `PE:decoded-main:e95074` | 334 | 135 | 21 | 178 | 0 | 26 |
| VariableRuntimeDxe | `PE:decoded-main:183128` | 147 | 53 | 2 | 89 | 3 | 1 |
| HttpBootDxe | `PE:decoded-main:be6c98` | 74 | 22 | 11 | 38 | 3 | 11 |
| BootMaintDxe | `PE:decoded-main:3edda0` | 57 | 26 | 0 | 30 | 1 | 7 |
| SmmPlatform | `PE:decoded-main:110ef50` | 51 | 1 | 18 | 32 | 0 | 14 |
| AodDxe | `PE:decoded-main:dca124` | 49 | 9 | 12 | 27 | 1 | 0 |
| AmdPbsSetupDxe | `PE:decoded-main:d88694` | 39 | 5 | 12 | 20 | 2 | 8 |
| AodSmm | `PE:decoded-main:df9d2c` | 35 | 0 | 13 | 22 | 0 | 0 |
| CbsSetupDxeSTX | `PE:decoded-main:1abe314` | 34 | 8 | 9 | 15 | 2 | 4 |
| SetupMenuService | `PE:decoded-main:11aafa0` | 26 | 2 | 6 | 16 | 2 | 3 |
| Other 75 modules with stops | | 625 | 140 | 158 | 306 | 21 | 96 |
| All modules with stops | | 1,831 | 535 | 329 | 924 | 43 | 193 |

Run `python3 scripts/query_stage57.py module SetupUtility` to locate published variable candidates and module references. Compare candidates using the module and call RVA in their query results. Use the [variable discovery report](../../verification/stage57-variable-discovery.json.gz) for stop observations under that module ID.

## IFR and settings review

The table ranks the eight FormSets with the most queued questions and includes AMD PMF for the PMF handoff. The largest existing packet gives each group a starting point. IFR condition counts cover entire FormSets. The question counts come from the review queue and can include questions without conditions.

| FormSet | FormSet ID | IFR conditions | Questions queued | Packets | Largest packet |
| --- | --- | ---: | ---: | ---: | --- |
| RAIDXpert2 Configuration Utility | `FS:decoded-main:e583c8` | 1,085 | 747 | 4 | [470 questions](../../evidence/setup/review-queue/packet-S57-8f44a1852f997b605330.json.gz) |
| AMD CBS | `FS:decoded-main:1ae0b7c` | 263 | 457 | 2 | [388 questions](../../evidence/setup/review-queue/packet-S57-c1bcfde9833bd9398be4.json.gz) |
| AMD PBS | `FS:decoded-main:d988cc` | 44 | 192 | 2 | [179 questions](../../evidence/setup/review-queue/packet-S57-4335574e34cc224c9fd4.json.gz) |
| AMD Overclocking | `FS:decoded-main:df2fac` | 124 | 160 | 2 | [133 questions](../../evidence/setup/review-queue/packet-S57-0298c00e37eaebafdb8a.json.gz) |
| Broadcom NetXtreme Gigabit Ethernet | `FS:decoded-main:1af4eb8` | 77 | 147 | 2 | [131 questions](../../evidence/setup/review-queue/packet-S57-d657d372e54b4eee2484.json.gz) |
| Advanced | `FS:decoded-main:ed89fc` | 25 | 84 | 2 | [66 questions](../../evidence/setup/review-queue/packet-S57-a6f5b9830c86c2ad8d4b.json.gz) |
| Security | `FS:decoded-main:f0b62c` | 64 | 49 | 6 | [29 questions](../../evidence/setup/review-queue/packet-S57-81b89dddb26569e68936.json.gz) |
| Boot | `FS:decoded-main:f098fc` | 61 | 45 | 4 | [21 questions](../../evidence/setup/review-queue/packet-S57-2972395f21c0b22f798d.json.gz) |
| AMD PMF Feature | `FS:decoded-main:db6f50` | 7 | 27 | 1 | [27 questions](../../evidence/setup/review-queue/packet-S57-11c222fd19c008db91c9.json.gz) |

Run `python3 scripts/query_stage57.py formset FS:decoded-main:e583c8` to find the corresponding records. Start from a packet question and check its condition dependencies in the central database before tracing any separate registration or browser filtering path. See the [review queue](../../evidence/setup/review-queue/index.json), [FormSet catalog](../../evidence/setup/formsets.json) and [condition catalog](../../evidence/setup/conditions.json).

## Counting method

- Distinct stops group the published discovery observations by module ID, module SHA-256, stop RVA, reason and direct target RVA. The 2,683 observations collapse to 1,831 groups across 86 modules. The “Other stops” column combines 37 budget stops and six unsupported operations. The variable column uses the distinct calls already recorded in the [variable access index](../../evidence/setup/stage57/variable-access-review.json.gz).
- Count IFR condition IDs once per FormSet. The 1,852 conditions contain 1,415 `SuppressIf`, 419 `GrayOutIf`, 14 `DisableIf` and four `InconsistentIf` records. Sum queued questions by the FormSet ID in the packet index. Both totals reconcile with the [coverage report](../../verification/stage57-coverage.json).
- This page contains group totals, catalog identifiers and pointers to existing evidence. The detailed indexes remain subject to the [publication limits](../../evidence/setup/stage57/PUBLICATION_LIMITS.json).

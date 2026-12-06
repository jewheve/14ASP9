# Stage 56 research updates

Stage 56 remains in progress for PSCN24WW on the Lenovo Yoga Pro 7 14ASP9. Stage 55 remains the closed engineering reference. These are summaries of read-only analysis and isolated execution.

## Graphics and boot option handling

BDS reads two independently sourced settings buffers when ranking graphics candidates. The original selector has a rank branch for two consecutive adapter values, one of which is absent from the corresponding IFR choice list. This establishes the candidate ranking rule. Which graphics handle the laptop chooses in each boot condition requires live evidence.

BDS uses different predicates when registering new network options and when deciding whether an existing option meets current policy. The registration path excludes URI handles and has a separate Wi-Fi configuration gate. Existing-option eligibility can allow URI paths under selected modes. HTTP Boot option persistence remains open. The two examined memory-backed image loading paths identify temporary `LoadFile` providers. The Front Page and CBMR entry roots remain open.

## IPv6 form behavior

The IPv6 general callback sends the policy, DAD count and interface identifier in order. A negative setter result stops later calls. The interface identifier parser accepted the tested valid groups and rejected oversized and extra groups. A late parser error can leave earlier parsed bytes in the working state. The form callback and `RouteConfig` outcomes do not determine per-device persistence.

## Analysis and verification

The p-code tracer can follow an allocated buffer returned through an output parameter and track that allocation across arithmetic, loads and resolved calls. It reports repeated same-site allocation and unresolved address bounds. Seven synthetic provenance tests passed. The firmware research run passed 56 checks, skipped four historical checks, and ran 6,231 bounded execution cases across 26 scopes. The native evidence and full reports remain with the local research checkout.

## AMD CBS and PEI policy

The CBS entry filters the processor signature before its PPI and notification registration. Its installed PPI can create a GUID HOB with the selected configuration. The consumer prefers that HOB and falls back to the named `AmdSetup` variable and local initialization. The variable reader checks the probe status and expected payload size before reading, and migrates an older header within an independently checked length interval.

The native analysis followed 27 selected CPU and chipset fields into the correct DynamicEx token namespaces. Core Performance Boost and both L2 prefetch controls reach distinct CCX update predicates. NB Azalia reaches an additional zero-gated NBIO update. USB0 and USB1 populate independent FCH controls. Four I3C controller choices feed a staged mask, and the separate mode setters have controller-dependent gates. Mode consumption and effective hardware state remain open.

The unified offline run passed 56 checks with four historical skips. It ran 6,943 original-instruction fixtures across 33 scopes. The research database now associates 104 questions with scoped behavior, including 90 with verified field reads and 92 with identified consumers. The tested boundaries cover configuration paths and arguments, with device acceptance and persistence still open.

## CBS DXE and USB4 handoff

The CBS DXE base can use the PEI HOB as its configuration cache. The setup driver's separate initializer and Config Access route can both submit `AmdSetup` variable writes. The setup initializer accepts one additional byte at the upper edge of the old-payload interval. The browser route preserves the variable service result independently of its subsequent communication branch.

Five CBS USB4 fields reach scoped policy consumers. The USB4 pre-connection-manager control changes policy selection in PEI and gates a later initialization group in DXE. On the observed ordinary dispatch route, CBS can issue two router policy writes before the PBS/FCH override path. The separate platform policy sampler has an additional ordering question.

The unified offline run passed 56 checks with four historical skips. It ran 7,093 bounded original-instruction fixtures across 40 scopes. The research database now links 109 questions to scoped evidence, including 95 verified field reads and 97 identified consumers. Two router questions have conditional overwrite evidence. Hardware application and persistence remain open.

## Official model simulator and firmware forms

Lenovo's graphical simulator identifies Yoga Pro 7 14ASP9 (83HN), has five main tabs, and displays generic PSCNXXWW and PSECXXWW version labels. Its Configuration section has 19 rows. Eighteen have a unique matching prompt in the decoded PSCN24WW Configuration FormSet. The comparison script records exact prompt joins and keeps the simulator's initial state distinct from the original IFR condition.

| Prompt | Lenovo simulator | PSCN24WW declaration |
| --- | --- | --- |
| Storage Controller Mode | Initially visible and enabled, with AHCI selected. | The matching question is inside an unconditional suppression scope. The stored field has a separately verified BDS reader. |
| UEFI Wi-Fi Network Boot | Initially disabled. The profile names Wireless LAN and cloud recovery as dependencies. | The question has distinct suppression and gray predicates. The gray predicate refers to additional questions. |
| Charge In Battery Mode | Initially enabled. The profile names Always On USB as its dependency. | The question has a suppression condition that also refers to a capability question, and a separate gray condition. |

The model guide supports the normal Setup interface. Effective browser state needs evidence from the corresponding machine and firmware build.

[Lenovo product reference](https://psref.lenovo.com/syspool/Sys/PDF/Yoga/Yoga_Pro_7_14ASP9/Yoga_Pro_7_14ASP9_Spec.pdf) · [Lenovo graphical simulator](https://download.lenovo.com/bsco/index.html#/graphicalsimulator/Yoga%20Pro%207%2014ASP9%20%2883HN%29)

## Cloud recovery option cleanup

The original BDS cleanup distinguishes the existing cloud recovery option by its exact description and reads the corresponding Setup byte from a separately requested buffer. A zero byte selects the cleanup branch. Other tested values skip it. In the original-instruction replay, the branch used the existing output byte even when the mocked variable read failed without writing that byte.

The cleanup helper compacts the in-memory boot order and submits deletion of the matching boot option. The containing function subsequently submits the resulting order by a separate variable operation. The scoped replay passed 29 cases and stopped at firmware service boundaries. Board variable acceptance and supported cloud recovery availability remain open.

## Recorded coverage and resume point

| Scoped measure | Start of this session | Current local verification |
| --- | ---: | ---: |
| IFR questions linked to lifecycle evidence | 55 | 110 |
| IFR questions with verified field reads | 43 | 96 |
| IFR questions with an identified native consumer | 44 | 98 |
| Stage 56 original execution paths audited | 14 | 45 |
| Bounded original-instruction cases | 426 | 7,122 |

The last unified invocation passed 52 checks, skipped four historical checks, and hit four environment failures. The retry used the pinned LLVM executable and the extraction directory expected by the REA check. All four retried checks passed. The 7,122 execution cases include 7,093 in the unified run and 29 in the separate cloud replay.

Stage 56 remains in progress. Resume cloud recovery from the option producer and the effective variable outcomes. Priority questions remain the Front Page and CbmrApp root callers, the remaining settings stores, and the UEFI variable outcomes and controller behavior identified in the CBS and USB4 paths above.

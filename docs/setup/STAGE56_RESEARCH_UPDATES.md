# Stage 56 research updates

Stage 56 remains in progress for PSCN24WW on the Lenovo Yoga Pro 7 14ASP9. Stage 55 remains the closed engineering reference. These are summaries of read-only analysis and isolated execution.

## Graphics and boot option handling

BDS reads two independently sourced settings buffers when ranking graphics candidates. The original selector has a rank branch for two consecutive adapter values, one of which is absent from the corresponding IFR choice list. This establishes the candidate ranking rule. Which graphics handle the laptop chooses in each boot condition requires live evidence.

BDS uses different predicates when registering new network options and when deciding whether an existing option meets current policy. The registration path excludes URI handles and has a separate Wi-Fi configuration gate. Existing-option eligibility can allow URI paths under selected modes. HTTP Boot option persistence remains open. The two examined memory-backed image loading paths identify temporary `LoadFile` providers. The Front Page and CBMR entry roots remain open.

## IPv6 form behavior

The IPv6 general callback sends the policy, DAD count and interface identifier in order. A negative setter result stops later calls. The interface identifier parser accepted the tested valid groups and rejected oversized and extra groups. A late parser error can leave earlier parsed bytes in the working state. The form callback and `RouteConfig` outcomes do not determine per-device persistence.

## Analysis and verification

The p-code tracer can follow an allocated buffer returned through an output parameter and track that allocation across arithmetic, loads and resolved calls. It reports repeated same-site allocation and unresolved address bounds. Seven synthetic provenance tests passed. The firmware research run passed 56 checks, skipped four historical checks, and ran 6,231 bounded execution cases across 26 scopes. The native evidence and full reports remain with the local research checkout.

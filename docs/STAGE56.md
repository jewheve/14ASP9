# Stage 56 — PSCN24WW interfaces and setting behavior

**In progress.** [Stage 55](STAGE55.md) closed on 2026-12-06 as the engineering reference baseline for this analysis. The [existing setup evidence](../evidence/setup/README.md) remains the central database. All 11 [open records](setup/UNKNOWN.md) carry forward with their original status and IDs. The input remains the Lenovo Yoga Pro 7 14ASP9 PSCN24WW image identified in [firmware provenance](../firmware/SOURCES.json).

## Scope and evidence standard

Inventory HII, dynamically created forms, internal applications, and non-HII interfaces. For each route trace dispatch and installation, registration and removal, filters, physical and firmware inputs, mode and hardware dependencies, and the eventual display call. Confirm official engineering or diagnostic entry only with model-specific evidence and within the documented authorization boundary.

Record each question or internal field in its own execution context. The independent lifecycle checkpoints are firmware presence, interface registration, visibility, editability, validation, save, retention across reboot, native read, application gates, delivery to a consumer, consumer acceptance, and the continuing effect after later policy. A value-class record must specify its route and evidence. Distinguish UI declarations from Config Access, runtime storage and controller effects.

Track effective boot/event order, shared writers, dependencies and board applicability alongside the decision. Cover CPU, memory, graphics, power/thermal/fans, charging and battery, PCIe, USB/USB4, storage/RAID, networking, ACPI, boot/resume, platform management, diagnostics/service and security policies. Trace Lenovo, AMD and Insyde paths across these areas.

Use `STATIC_VERIFIED`, `OFFLINE_TESTED`, `OWNER_REPORTED`, `INFERRED` and `UNKNOWN` for evidence. Report hashes and coordinate domains, success and failure branches, call and data edges, verification method and limits. Make claims and progress queryable under `evidence/setup/`. Keep original images/extracts and full vendor-derived listings local.

## Baseline and completion

The inherited catalog has 41 static FormSet records, 57 reviewed interface inventory records, 2,339 IFR question records and 47 VarStore declarations. These denominators describe the existing catalog. Distinct fields, reachable interfaces, final consumers and board-visible states need separate evidence and denominators.

Stage 56 remains active across checkpoints until every available firmware path in scope has been investigated and each unresolved outcome has a specific blocker and required evidence. Use supported read-only evidence acquisition for missing board state. Firmware, EC, live setup variables and trust protections are outside the write scope.

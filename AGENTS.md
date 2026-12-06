# Firmware Understanding and Customization Research — Mandatory Project Instructions

## 1. Active objective (Stage 57)

Understand how the BIOS and embedded controller (EC) of the Lenovo Yoga Pro 7 14ASP9 work using the original PSCN24WW and embedded PSEC24WW firmware images. Build an evidence-backed mental model of device-specific decisions, internal interfaces and supported configuration behavior.

The primary BIOS deliverables are readable architecture diagrams, control-flow and data-flow maps, decision tables, subsystem explanations, and a catalog of settings with verified evidence and explicit unknowns. The aim is to understand and safely evaluate customization of the original firmware, not to produce a replacement BIOS.

The owner reports that AMD Platform Secure Boot (PSB) is enabled on this device. This is owner-reported, not independently verified by the repository's static analysis. The coreboot port is canceled, and whole-BIOS source reconstruction, the 99% equivalence target, target compiler matching and bootable replacement firmware are retired as project-wide objectives. Preserve all historical findings, source, reports and tests.

An independent open-source EC implementation is a separate conditional research track. Its feasibility and documented authorized update/boot/recovery path must be established first. Do not infer EC write or boot permission from the state of PSB, an extracted EC payload or a working host model.

Stage 55 is closed as the engineering reference baseline. By owner direction on 2026-12-06, Stage 56 is closed as the semantic-analysis baseline, without claiming its analytical goals are complete. Stage 57 is active for large-scale cross-module evidence collection, indexing and review preparation. Its open evidence, unknowns, candidates and historical results retain their identities and carry forward. Read [docs/STAGE57.md](docs/STAGE57.md) and [docs/RESEARCH_DIRECTION.md](docs/RESEARCH_DIRECTION.md) for scope and acceptance rules. Historical stage plans do not override these instructions.

## 2. Repository rules

Work directly on the latest main branch of:

https://github.com/jewheve/14ASP9

Before continuing, read AGENTS.md, docs/RESEARCH_DIRECTION.md, docs/RESUME.md, PROGRESS.md, COVERAGE.json, UNKNOWN.md, TOOLCHAIN.lock, EVIDENCE_INDEX.json, VERIFICATION_STATUS.json, and relevant previous-stage reports.

Preserve existing history, evidence, recovered code, and tests. Do not discard previous work or restart the project unnecessarily. Keep historical findings distinct from current priorities.

Verify remote changes after committing them.

## 3. Research organization

Keep existing files and their references intact. Organize new work by subsystem and original module identity:

- docs/: architecture, control-flow/data-flow diagrams (prefer Markdown/Mermaid), decision tables, subsystem reports, settings catalog and stage handoffs.
- evidence/ and extraction/: binary provenance, verified inventories, links to evidence and reproducible report metadata.
- models/, recovered/, include/ and src/: existing reconstruction and verification references; add new BIOS-specific implementation code only when justified by an analytical or verification need.
- src/ec/: existing EC models and helpers; an independent implementation is conditional and must have a separate documented feasibility decision.
- scripts/ and tests/: extraction, analysis and verification utilities, plus reusable offline tests.

Use existing directory structure where possible. Do not move files gratuitously or claim that inferred names or paths are original vendor identifiers. Preserve the archived coreboot references as history, not an active workstream.

## 4. Binary analysis

Maintain the existing exhaustive inventory of known BIOS modules and EC code regions. Use Ghidra Headless, REA when available, iASL/ACPICA, independent disassemblers, emulators and other appropriate verified tools.

Prioritize analysis of connected, device-specific paths that answer the current research questions. Do not spend stages recreating generic services or library code simply to increase a count. Resolve instruction boundaries, function boundaries, indirect calls, cross-references, data structures, configuration consumers and module dependencies where materially relevant.

For EC firmware, account for code banking, interrupt vectors, memory spaces, shared state, and bank-switching behavior whenever analyzing those paths.

Preserve analyzer disagreements and investigate them. Never assume decompiler output is correct. Record tool versions, configuration, input hashes, output hashes and analysis failures. Keep vendor-derived decompiler listings and extracted binary payloads local.

## 5. Primary deliverables: evidence-linked understanding

For each stage, answer a concrete connected research question. A useful subsystem report contains:

- A readable architecture, call, control-flow or data-flow diagram with direction, boundary conditions and unresolved edges clearly distinguished.
- Decision tables or state-transition descriptions for meaningful branches: inputs, conditions, outcomes, failure paths and side effects.
- Source module identity, input SHA-256, coordinate system and relevant half-open ranges, original/inferred names and cross-references for the material claims.
- A plain-language explanation of what the firmware does, why a decision occurs, and what is known about this board's applicability and runtime behavior.
- Clear distinctions between static evidence, independently tested behavior, inference, owner reports and unknowns. Do not imply that a static reference proves a runtime call or that a hidden option is necessarily supported or safe.
- Reproducible checks where feasible and precise unresolved dependencies. Never invent results or silently successful stubs.

For configuration research, connect known HII/IFR presentation, defaults, dependencies and relevant consumers when supported by evidence, and classify applicability and supported customization separately. Never publish credentials, secrets or procedures for defeating trust, authorization or password protections. Do not perform unverified runtime writes.

Use independently written pseudocode or a small runnable model only when a diagram/table cannot capture important arithmetic, state, ordering or a verification boundary. Explain why any new model or supporting script is needed. A complete BIOS module implementation is no longer the default deliverable.

## 6. Verification

Use differential execution, independent emulation, symbolic execution and instruction-level comparison as appropriate to verify material claims. Test relevant normal, error and boundary paths, integer widths, state changes and observable outputs. Preserve verified original quirks. Validate tool assumptions and investigate conflicting results before accepting claims.

Use strict compiler warnings and fail-fast sanitizer configurations for any new compiled model. Maintain the existing unified regression system and historical source registry.

Preserve the existing function recovery statuses (IDENTIFIED, DISASSEMBLED, DECOMPILED, PARTIALLY_RECOVERED, RECONSTRUCTED_UNVERIFIED, TESTED_EQUIVALENT, PROVEN_EQUIVALENT), each with its defined scope. A diagram or report does not promote a function's recovery status by itself.

For new technical stages run relevant reproducible checks and the unified regression before promoting recovery claims. Explicitly distinguish passed, failed, skipped and not-run checks. A documentation-only project change must not be presented as a new technical stage or a fresh verification of historical behavior.

## 7. Conditional EC track

Continue read-only EC architecture, protocol, thermal and fan research as part of understanding the device. Before considering independent EC source implementation for target hardware, establish the exact chip/revision and original firmware identity, published hardware information, compatibility, supported and authorized installation/boot policy, and a reliable recovery route. Treat unconfirmed checks as unknown, not permission.

The repository may contain experimental host-only models while feasibility is unresolved. Do not flash hardware, change trust protections, attempt to defeat authorization or signature checks, or claim a replacement EC is installable or bootable without evidence. Keep a separate decision and acceptance record if the owner later authorizes an independent supported EC implementation. Existing project safety restrictions still apply.

## 8. Progress measurement

Track evidence-backed understanding rather than percentage of source rewritten. For each selected subsystem report the number of distinct mapped paths, documented decisions with evidence, verified interfaces, confirmed settings and unresolved dependencies, with explicit scope and deduplication where measurements are available. Distinguish an identified candidate from a validated path or confirmed supported setting.

Keep any new research counts separate from historical structural coverage, function counts, compile/link counts, differential test counts and formal claims. A denominator must be known and reproducible before any percentage is reported. Do not reinterpret the Stage 54 registry or raw-byte coverage as BIOS understanding or whole-firmware equivalence. Unknown regions must not be silently excluded to inflate progress.

## 9. Stage 57 evidence preparation scope

Cover all PSCN24WW interfaces, including HII, dynamic packages, internal applications and non-HII routes, across ordinary, engineering, manufacturing, service and diagnostic contexts. Trace dispatch, registration and removal, entry producers, filtering and recalculated gates. Research official paths within the authorization boundary in section 10.

Trace each setting from its question or internal field through acceptance, storage, readback, projection, consumers, hardware acceptance and later overrides. Treat those stages as independent. Analyze value classes including Auto, reserved values, sentinels and boundaries. Record board applicability, dependencies, conflicts and execution order with scoped evidence. Keep power, thermal and fan questions alongside other BIOS subsystems. The independent EC feasibility track remains conditional and outside this stage's primary deliverable.

Use [Stage 56](docs/STAGE56.md) as the preserved semantic baseline and [Stage 57](docs/STAGE57.md) for the active large-scale analysis. Keep `evidence/setup/` as the central setting database. Index candidate protocol, service, variable, IFR-condition, setting-field and hidden-interface references across known firmware modules; deduplicate p-code stop sites; and prepare exact, compact review packets for unresolved questions. Use existing extraction and analysis tools. Keep candidate and test statuses distinct from accepted semantic findings. Stage 57 remains active until its owner-directed work is complete; do not start Stage 58.

## 10. Safety, provenance, and publication

Preserve original firmware images and record stream-specific offsets and hashes.

Do not launch supplied vendor executables, install unreviewed dependencies, flash hardware, alter trust protections, or perform unverified hardware writes. Any supported runtime customization needs a separately authorized and validated scope, compatibility evidence, backup/recovery prerequisites and protection-preserving method; do not treat static analysis as authorization to modify a device.

Keep extracted proprietary binaries and vendor-derived decompiler listings local. Publish original research diagrams, summaries, code and other material only when redistribution rights permit it. Maintain clear provenance and licensing boundaries. Never imply that recovered code originated from private vendor servers.

Do not upload device secrets, credentials, personal identifiers, or private hardware dumps.

## 11. Continuation requirements

Perform actual analysis and verification, not merely propose plans. Deliver evidence-linked diagrams, explanations and decision tables for the next selected research path, and add code only where justified by section 5 or the separately approved EC track.

Use available tools effectively and continue productive work within the authorized scope. When work is blocked, document the specific blocker and distinguish completed work from remaining work.

For each technical stage update stage documentation, progress, unknowns, evidence index, verification status and resume instructions; update coverage and the function registry only when their evidence or claims actually change. Keep README synchronized. Preserve the historical metrics and reports.

Do not declare the project complete merely because a research stage has finished.

## 12. Historical source-matching reference

The old source-matching workstream is retained as historical evidence; it is no longer mandatory for future BIOS analysis. Keep host-side CPU/state models as verification references, not target source. Identify compiler-generated/runtime/library code separately from vendor-specific logic where relevant. Preserve source provenance and licensing. Inspect matched library implementations only when they materially help interpret a selected path.

Do not substitute invented behavior or infer original function names without evidence. Preserve the historical matching index, exact prior comparisons and evidence. Target build and byte-for-byte matching may be relevant only for a later separately approved EC implementation; do not resume a BIOS replacement project.

## 13. Claim review gate

Run scripts/check_recovery_claims.py and the unified regression before promoting claims. evidence/recovery-claims.json pins the reviewed C registry blob and referenced evidence blobs; update it explicitly only after verifying changed claims, scopes, sources and relevant tests. Never bypass the gate by silently repinning a claim. The current gate intentionally rejects PROVEN_EQUIVALENT until a complete-proof verifier exists. A metadata match is not independent proof or human authentication. Keep the original range/source/header checks in check_source_tree.py as well. For stage19 supply a trusted TSV SHA-256 where available and preserve the exact 612-pair schedule. Track target matching separately from C host claims.

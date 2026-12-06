# Active research direction — PSCN24WW interfaces and settings

**Historical owner decision after Stage 54 (2026-12-03).** The owner reports AMD PSB enabled on this laptop. The repository has not independently established the live policy or its complete scope. Coreboot development is canceled. The old whole-BIOS source reconstruction and 99% equivalence objectives are retired. No source, verification history or prior evidence is deleted.

## Primary objective and outputs

Understand the Lenovo Yoga Pro 7 14ASP9 firmware at the subsystem and decision level, by tracing device-specific interface and configuration behavior. Stage 56 uses connected, reproducible research batches across the entire BIOS scope.

Use Markdown and Mermaid diagrams, decision tables, evidence-backed descriptions, and a structured catalog of settings and dependencies. Retain source models as cross-checkable references and write focused models or analysis tools only when the research question warrants them. The following diagram describes the **research workflow**, not an observed firmware call graph.

```mermaid
flowchart TD
    A[Pinned original firmware and prior evidence] --> B[Choose one device-specific research question]
    B --> C[Trace relevant modules, data and decisions]
    C --> D[Cross-check independent evidence]
    D --> E[Diagram and decision table]
    D --> F{Need a focused model to verify behavior?}
    F -->|Yes| G[Offline test or small model]
    F -->|No| H[Record evidence and uncertainty]
    G --> H
    E --> H
    H --> I[Publish scoped findings and next handoff]
```

## Active technical stage (56)

The owner closed [Stage 55](STAGE55.md) on 2026-12-06 as the engineering reference baseline. Its 11 unresolved evidence records carry into [Stage 56](STAGE56.md) with their original identifiers, status and evidence. Stage 56 covers original PSCN24WW interface dispatch, activation and access, plus the full lifecycle of IFR settings and internal fields on the 14ASP9.

Analyze processor, memory, graphics, power, thermal, fans, charging, battery, PCIe, USB/USB4, storage/RAID, networking, ACPI, boot/resume, platform management, diagnostics/service, security policy and the Lenovo, AMD and Insyde setup components. Allocate work across the BIOS scope. The owner will address the thermal/power issue after understanding the system as a whole.

For each interface, prove the examined entry, registration, removal and visibility decisions and their mode and hardware dependencies. For each setting and distinct value class, scope every claim to its route, boot context and board inputs. Establish the path from editing and acceptance to persistence, consumers and later policy. Record a request to a consumer separately from its acceptance, physical effect and survival of later writes. Search indirect calls, whole-buffer copies and computed indices before dispositioning a field. A missing reference does not prove an ignored or unsupported setting.

Stage 56 can close when every analyzable route is investigated and each remaining unresolved outcome has a specific evidence gap and, where applicable, a supported read-only acquisition method. Measure interface and question decisions against separate, reproducible denominators. Preserve unresolved records and resume within Stage 56 at checkpoint boundaries.

## Per-stage acceptance checklist

- Define a connected question, the specific input version and the scope of the analysis.
- Publish one or more readable diagrams with evidence-linked nodes and arrows; label unresolved, inferred or synthetic edges.
- Explain key inputs, decisions, outputs, state and failure behavior in a decision table where applicable.
- Cite original module identity, SHA-256, coordinates/ranges, relevant prior reports and exact verification method for material claims. Separate observed behavior from explanatory simplification.
- Where configuration is relevant, record the setting's descriptive identity, evidence of presentation/default or dependency, consumer and board applicability (if established), risk, and documented supported customization status. An identified candidate is not a confirmed option or supported control. Do not publish secrets, protected credential data or instructions to defeat trust or authorization.
- Where useful, independently verify a material behavior using pinned binaries, appropriate decoders, offline emulation or small reproducible models. Record conflicting/analyzer limitations and skipped checks.
- Update the stage report, progress, evidence index, verification status, unknowns, README and resume handoff. Change registry/coverage only if evidence warrants it. Do not count a diagram or report as recovered source or proven behavior.

## EC as a separate conditional track

The project has existing image evidence for PSEC24WW (Stage 17) and scoped EC helper and fan investigations. Continue understanding EC state, communications, thermal/fan behavior and integration with the original BIOS. That research remains useful even if replacement is not practical.

An independent open-source EC implementation is a possible future effort only if the supported hardware, firmware identity, interface requirements, authorization/verification policy, documented installation method and reliable recovery path are established, and the owner separately authorizes that scope. PSB alone neither proves nor disproves EC feasibility. No device writes, flash attempts, trust-protection changes, or unverified experiments on the laptop are part of this research. A host model is not a deployable EC firmware.

## Progress baseline

Stage 55 is the closed engineering-reference stage. Its 79 registered host exports, 19 whole helpers tested in explicit scopes, 60 partial models, 43 registered C files and historical unified regression of 54 passes / 4 skips / 0 failures remain evidence, not a new measure of understanding. The whole-firmware semantic denominator is still unknown.

Track distinct subsystem paths with verified decisions, confirmed interfaces and settings with evidence, and unresolved dependencies. Report the scope and how duplicates are handled. Do not estimate an overall percentage until a defensible denominator exists.

See [AGENTS.md](../AGENTS.md), [RESUME.md](RESUME.md), [PROGRESS.md](../PROGRESS.md) and [UNKNOWN.md](../UNKNOWN.md). Historical stage descriptions and coreboot references are retained for provenance; they no longer direct future work.

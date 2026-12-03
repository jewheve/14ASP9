# Active research direction — firmware understanding

**Owner decision, after Stage 54 (2026-12-03).** This is a change of project scope, not a new technical stage or new hardware finding. The owner reports AMD PSB enabled on this laptop. The repository has not independently established the live policy or its complete scope. Coreboot development is canceled. The old whole-BIOS source reconstruction and 99% equivalence objectives are retired. No source, verification history or prior evidence is deleted.

## Primary objective and outputs

Understand the Lenovo Yoga Pro 7 14ASP9 firmware at the subsystem and decision level, with emphasis on device-specific behavior and supported customization of the original firmware. A successful stage makes a concrete path understandable and reproducible; it need not add any C exports.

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

## Priorities for the next stages

| Priority | Track | Primary research question |
| --- | --- | --- |
| 1 | BIOS Setup, HII and IFR | Which benign configuration options and dependencies exist, what controls their presentation, and what evidence connects them to supported behavior on this board? |
| 2 | Power, thermal and fan policy | Which inputs, policies, ACPI/EC interfaces and decisions govern observable device behavior? |
| 3 | EC understanding and feasibility | How does the known embedded image operate, and is an independent implementation supportable through an authorized installation and recovery path? |
| 4 | Other relevant BIOS subsystems | What additional memory, initialization or platform-service paths are required to answer practical questions? |

These priorities are not evidence of runtime support or permission to write settings. Retire an otherwise interesting low-level path if it does not answer a selected question; revisit it when a dependency requires it.

### First active technical stage (55)

Start from the existing pinned HII forms and string candidate inventories (Stages 7–8), relevant SetupUtility evidence and available extraction tools. Reconcile candidate identities and parse/resolve a bounded, benign settings group with reliable provenance. Produce a subsystem/relationship diagram and a decision table explaining the evidence for visibility, defaults, dependencies and actual consumers where resolvable. Mark unexplained or unsupported candidates separately; do not infer that the hardware implements every menu item, or that a hidden setting is supported for modification. Keep configuration assessment read-only. Do not continue Stage 54's PEI provider path merely because it was the old next step; use the completed models if relevant to a later question.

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

Stage 54 remains the last completed technical stage. Its 79 registered host exports, 19 whole helpers tested in explicit scopes, 60 partial models, 43 registered C files and historical unified regression of 54 passes / 4 skips / 0 failures remain evidence, not a new measure of understanding. The whole-firmware semantic denominator is still unknown.

Track distinct subsystem paths with verified decisions, confirmed interfaces and settings with evidence, and unresolved dependencies. Report the scope and how duplicates are handled. Do not estimate an overall percentage until a defensible denominator exists.

See [AGENTS.md](../AGENTS.md), [RESUME.md](RESUME.md), [PROGRESS.md](../PROGRESS.md) and [UNKNOWN.md](../UNKNOWN.md). Historical stage descriptions and coreboot references are retained for provenance; they no longer direct future work.

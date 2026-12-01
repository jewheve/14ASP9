# Yoga-Pro-7-14ASP9-Firmware

Work directly on `main`. Stage 7: batch structural analysis and handoff prepared for all 489 known PE images, 472 DEPEX sections, 84 ACPI candidates and 41 HII forms candidates. See [HANDOFF.md](docs/HANDOFF.md) and [stage7-summary.json](extraction/stage7-summary.json) for tested reproduction workflow and limitations. Four complete helpers and one SPD selector block tested in defined scopes; one hand-lifted model checked with Z3. Two thermal arithmetic models and one SPD read method partially recovered. No complete function formally proven; no bootable coreboot port. See [PROGRESS.md](PROGRESS.md), [COVERAGE.json](COVERAGE.json), [VERIFICATION_STATUS.json](VERIFICATION_STATUS.json), [UNKNOWN.md](UNKNOWN.md) and [AGENTS.md](AGENTS.md). No proprietary firmware images committed.

Stage 8 extends the dependency and HII string inventories, proves one additional scoped GUID comparison output model, and supplies a tested unified regression harness. See [STAGE8.md](docs/STAGE8.md). Further work is possible in the current environment; full firmware recovery remains incomplete.

Stage 9 locates two PCD v7 databases (3985 records, 3141 distinct namespace/token keys), resolves the static SPD count and tests a restricted HOB payload model. See [STAGE9.md](docs/STAGE9.md). No complete new function equivalence, hardware validation or EC recovery.

Stage 10 adds verified AMD directory framing (including BIOS L2 directories) and provisional APCB candidates. See [STAGE10.md](docs/STAGE10.md) and [directory index](extraction/amd-directory-index.json). No authentication or whole-firmware equivalence claim.

Stage 11 structurally validates six APCB V3 copies and adds static fan diagnostics evidence. See [STAGE11.md](docs/STAGE11.md). No measured fan RPM path or hardware validation yet.

Stage 12 identifies a static diagnostic RPM acquisition chain with a standard EC byte-read backend and adds a directly differentially tested decoding model. Actual Yoga activation not verified. See [STAGE12.md](docs/STAGE12.md).

Stage 13 traces the diagnostic provider's platform identity gate; PSCN24WW fails its version-format model. See [STAGE13.md](docs/STAGE13.md) for conditional negative board compatibility evidence and limitations.

For continuation in another environment, start with [docs/RESUME.md](docs/RESUME.md) and [firmware/HANDOFF_FILES.json](firmware/HANDOFF_FILES.json). The tested offline extractor recreates the FD from the exact original updater. Original binaries and convenience archives were not transferred to this repository.

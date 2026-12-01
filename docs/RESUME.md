# Resume from main (cloud handoff, after stage 13)

Repository: https://github.com/jewheve/Yoga-Pro-7-14ASP9-Firmware
Work directly on main. Read AGENTS.md, PROGRESS.md, COVERAGE.json, UNKNOWN.md, TOOLCHAIN.lock, EVIDENCE_INDEX.json, VERIFICATION_STATUS.json and docs/STAGE12.md + docs/STAGE13.md before analysis. Respect the latest main HEAD, not a stale commit. Preserve evidence and existing tests.

## Minimum input

Only one of the two original firmware files is required for the existing offline extraction pipeline:
- PSCN24WW updater: obtain the exact version from https://support.lenovo.com/us/en/downloads/ds570271 or use the owner's supplied local copy. The official support listing gives the same SHA-256 as firmware/SOURCES.json. Do not run the updater.
- Alternatively, use the exact already extracted WinPSCN24WW.fd and verify its SHA-256.

See firmware/HANDOFF_FILES.json for all five original filenames, byte sizes, SHA-256 hashes, recovery instructions and actual transfer status. The five binary/archive files were not uploaded to this repository: direct terminal DNS failed, and the connected API accepts supplied text/base64 but cannot open a local file path. Do not mistake their manifest entries for stored bytes. No vendor image was committed, and the repository was verified private before these changes. The official source page was verified but an actual fresh vendor download was not tested in the terminal.

## Recreate the analysis inputs

From repository root, with the local original updater available:

    python3 scripts/extract_fd.py pscn24ww.exe WinPSCN24WW.fd
    python3 scripts/prepare_handoff.py WinPSCN24WW.fd work-inventory --disassemble

If FD is already available, skip the first command after verifying its hash. The new extractor uses Python 3 and the libarchive shared library; it extracts only the exact FD member into a new output file, validates both hashes and does not execute the original. It was actually tested on the original local updater and produced a byte-identical FD. Tested script Git blob 637e1c0719fd9fe5b48cafb9803ea1d74213cff5. The inventory script requires GNU and, with --disassemble, LLVM objdump. The base extraction pipeline was tested in stage 7, and the disassembly inventory separately in batches; the combined --disassemble invocation has not been rerun during this handoff.

Use docs/HANDOFF.md for the stage 7 inventory and docs/STAGE8.md for additional dependency/HII reports and regression commands. Stage 8 regression with the exact previous proof environment requires the pinned Z3 shared library; do not treat a different version or unavailable test as a verified match. REA is optional for this pipeline. The stage 7/8 archives are convenience copies of reports and code, not necessary prerequisites to regenerate the analysis; exact archive timestamps and compression need not be reproduced.

Keep extracted vendor binaries and generated local-only trees outside Git history. Do not commit private device dumps, proprietary images, secrets or credentials.

## Next technical work

Verify actual Ghidra, Java, iASL and other tool versions. Use the regenerated inventory to analyze the known PE and AML files. The 41,689 candidate seeds are not confirmed functions. Resolve ACPI external references without assuming every static table is installed at runtime. Prioritize board-specific EC, VPC, PMF and RPM paths. The generic diagnostic provider analyzed in stages 12-13 fails the extracted PSCN24WW version-format gate, conditionally on live identity; its EC map must not be assumed applicable to the Yoga. Internal EC firmware, board-specific measured RPM, full function equivalence and a bootable coreboot port remain unresolved. No flashing, device writes or security/thermal policy changes. Update evidence, verification, unknowns and progress on main as work proceeds.

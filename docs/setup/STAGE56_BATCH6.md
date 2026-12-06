# Stage 56 checkpoint 6 — variable call discovery and scoped native consumers

The input was PSCN24WW from `main` at `06eca543b8e117df37ded265de263feab60e1fc7`. The [pause summary](STAGE56_RESEARCH_UPDATES.md#recorded-coverage-and-resume-point) reported 110 locally linked questions. The checkout's lifecycle database and paths yielded 69 linked questions, 51 field reads, 52 consumers and 24 Stage 56 paths. The later local records cited by the pause summary were absent from that commit. The measurements below use the published database as their baseline. The [Stage 55 snapshot](../STAGE55.md) reproduced its independent IFR report byte for byte, including 19,025 opcode ranges.

## Candidate discovery

The literal inventory covered 489 PEs and all 47 declared VarStores. Ninety-five modules had a co-located name and GUID from the selected inventory. GNU mapped operands in 93 modules. Ghidra decoded and exported functions for 86 modules with traceable anchors. LLVM agreed on 39,866 exported instruction boundaries. The raw p-code tracer associated 193 distinct module/call/store tuples across 54 modules with an exact name/GUID argument pair in the same abstract state. The [candidate report](../../verification/stage56-variable-discovery.json) has the individual addresses, argument positions, shapes, and declaration IDs.

| Store | Candidate call tuples | Evidence added in this batch |
| --- | ---: | --- |
| Setup | 83 | PXE allocated reader, 230-byte copy, +0x64 field gate |
| AMD_PBS_SETUP | 49 | CPM OEM DXE exact-size probe and read, with separate fallback construction |
| AmdSetup | 21 | CPM UMA synchronization reader and writer |
| HTTP_BOOT_URI_LIST | 17 | PXE replay and two variable-write paths |
| PmfSetupVar | 3 | PMF DXE two reads and one initialization writer |
| H2OFormDialogConfig | 2 | One-byte reader and two resolved writer tail calls behind the candidate helper |
| SystemConfig | 0 | The previously verified SetupUtility bridge provides the persistent Setup identity for the examined Network Boot Capability coordinate |
| AodSetupStx | 0 | Same-PE name/GUID pairs enter different functions in some of the original modules. Provider callbacks and indirect readers remain open |

The scope retained 2,683 stop observations across entry trials. This includes 1,089 unresolved loads, 200 unresolved stores, 744 unmodeled direct calls, 479 indirect calls, 128 indirect branches, 37 state-budget limits and six unsupported processor operations. Multiple entry trials can stop at the same RVA. Another 200 anchors had no decoded instruction or containing function. Candidate data shapes are tentative, including wrapper signatures. The allocating-reader test binds the PxeDummyDxe URI list at an independently reviewed caller. Under its synthetic success result the returned allocation supplies the count read at RVA `0x1f4b`. In that abstraction warnings carry no synthetic data. The native wrapper's second read separately tests the EFI error bit and normalizes a nonnegative result to success.

## Native paths

| Module and stable path | Verified boundary | Open effect |
| --- | --- | --- |
| AmdCpmPmfBoardDxe, `S56-PMF-DXE-READ` | Runtime Services at `0xd6e`, `0xdc5` and `0xe23` read, conditionally initialize and re-read the 341-byte store. Read error and warning separate at the first signed-status check. | Effective board variable outcome and the conditional validation results |
| AmdCpmPmfBoardDxe, `S56-PMF-DXE-PROJECT` | The shared buffer reaches `0x984`. A successful table lookup gates the `$AE0` projection. The 16 policy rows carry 96 distinct source fields, plus a separate enable. APTS, capability flags and binary-size records have separate predicates. | Consumer of the effective installed policy, later overrides and board application |
| PxeDummyDxe, `S56-PXE-URI-REPLAY` and `S56-PXE-URI-WRITES` | Driver Binding Start can call the saved-list replay at `0x1e98`. Family-specific policy gates the call to `0x10b4`, which can install DevicePath and LoadFile. Separate route code can request runtime or SMM list writes. | Matching live handle, persistence, and BDS menu eligibility |
| PxeDummyDxe, `S56-PXE-SETUP-GATE` | The first 230 Setup bytes are copied on the reviewed route. The existing SystemConfig-to-Setup save relation binds byte `+0x64` to Network Boot Capability. Only values 5 through 10 enter the two notification attempts. | Effective callbacks on the board and other network branches |
| H2OFormDialogDxe, `S56-DIALOG-CONFIG` | Eight descriptor rows install separate HII contexts with a common callback. The runtime reader and initialization writer use the same one-byte identity. A configuration error after registration releases the current package and interface. | Which application or browser operation selects each dialog on a real boot |
| AmdCpmOemInitDxe, `S56-CPM-UMA-SYNC` | The 1,648-byte CBS read and later write use the same name, GUID and buffer. The mode-1 size mismatch stages mode 2, size `0xffffffff` and automatic level 0. The store changes only on the relevant comparison paths. | Selected provider and descriptor on the 14ASP9, effective SetVariable, memory allocation and the last writer |
| AmdCpmOemInitDxe, `S56-CPM-PBS-DXE-LOADER` | The probe requires Buffer Too Small and length 384. Exact second-read success copies the buffer. A fallback initializes the working object and forces +0x33. The +0x86 sentinel check is part of that fallback. | Which caller observes the working default, and the later consumer of each field |

### PMF table projection

| Source in PmfSetupVar | Native destination and behavior |
| --- | --- |
| +0x06, +0x01 and +0x02 | Heartbeat copies as a dword. Nonzero +0x01 enables the dword at +0x02. |
| +0x0a through +0x24, selected members | The nonzero flags OR independent capability bits. The +0x0c, +0x15 and +0x1c subgroups conditionally copy eight indices, or four indices and a flags word. |
| +0x149 through +0x154 | Nonzero +0x149 gates the policy index and unsigned binary-size bytes. Each byte is multiplied by `0x7800` before the corresponding dword store. |
| +0x25 and the six 16-field arrays | A nonzero +0x25 enables a loop over 16 entries. Each table entry has a 22-byte stride. Four dword arrays at 54, 118, 182 and 246 and two byte arrays at 310 and 38 supply distinct fields. |
| +0x147 | A nonzero byte ORs bit 2 at table +0x1ec. |

The fixture observes the original instructions producing these in-memory changes, including untouched output bytes on disabled branches. It ends before event delivery and before any hardware side effect. The 138 declared questions now have scoped DXE read/consumer evidence. Device Support byte 0 retains its separately proven PEI behavior.

### PXE restart path

```mermaid
flowchart TD
    S["PXE driver binding Start"] --> P{"HTTP child policy"}
    P -->|"Eligible"| R["Read saved URI list"]
    R --> F{"Interface and family match"}
    F -->|"Eligible"| C["Construct child device path"]
    C --> L["Submit LoadFile interface"]
    F -->|"Filtered"| N["Skip entry"]
```

IPv4 requires the IPv4 policy byte to be nonzero. IPv6 requires both an enabled IPv6 policy byte and a nonzero context flag. The pre-replay helper can source the context flag from Network Interface Identifier 3.1 or its other device branches. The lifecycle evidence links a configured list to a later original replay path. A selectable Boot#### entry and the board result remain independent.

### Dialog callback

The eight declarations share one byte and one EFI variable GUID and retain their separate FormSet identities. All eight concrete context setup paths can register HII, then remove the respective package and interface when the configuration branch fails. For valid arguments, actions 0, 3 and 4 return success without consuming Value or updating ActionRequest. The original returns Unsupported for other valid actions and Invalid Parameter for the tested missing arguments. The application state of these proposed values is scoped to this callback. The real visibility and supported entry fields for the eight interfaces remain unknown.

## Reproduce discovery

Use the verified PSCN24WW extraction as `work`, and a new sibling directory as `scan`. Set `headless` to the pinned Ghidra launcher, `llvm_library` to the pinned decoder and configure the Temurin JDK. Ghidra imports only the extracted PE copies prepared for the candidate batches.

```fish
python3 scripts/setup_variable_calls.py "$work" "$scan" --prepare 4
mkdir "$scan/projects"
for batch in "$scan"/batch-*
    "$headless" "$scan/projects" (basename "$batch") -import "$batch" \
        -readOnly -max-cpu 1 -analysisTimeoutPerFile 60 -scriptPath "$PWD/scripts" \
        -postScript SetupPcodeExport.java "$scan" --anchor-dir "$scan"
end
python3 scripts/setup_variable_calls.py "$work" "$scan" --report "$scan/calls.json" \
    --llvm-library "$llvm_library"
python3 scripts/verify_stage56_setup.py --lookup variable HTTP_BOOT_URI_LIST
```

The verifier reports the reviewed call records alongside the existing evidence links. Keep original PE, p-code, and decompiler exports local. Use the [native report and unified test links](../STAGE56.md#checkpoint-6--variable-call-discovery-and-new-consumers) for the instruction windows and fixture outcomes.

## Restore the verified tools

Use the [Stage 36 installer](../STAGE36.md#reproduce-locally) for the eleven Ghidra, Java, Debian and ACPICA artifacts. For REA, clone tag `rea-agents-7.0.0` and verify commit `fc6867c5145d81031fe7637a56b75e4b720f20c9`. Fetch the published npm tarball from the registry and verify SHA-256 `a416261db3116c5c2b8c6696562d12477afd76dc0ff33fb75a5a46284355d5ea` before extraction. Its SHA-256 identifies the npm artifact. The source lock identifies the dependencies from the tag.

Copy the tagged `package.json` and `package-lock.json` into a new runtime prefix. Review the runtime package manifests and lock entries. The checked runtime entries resolve to HTTPS npm registry archives with SHA-512 integrity. Run `npm ci --ignore-scripts --omit=dev --no-audit --no-fund` with Node 24.22.3 and npm 11.19.1 in the local prefix. Unpack the pinned tarball to the prefix's `package` directory alongside `node_modules` and use `package/scripts/rea.mjs` as the launcher. The actual runtime checks used isolated XDG and temporary directories. [REA release](https://github.com/morluto/rea/releases/tag/rea-agents-7.0.0) · [Published npm package](https://registry.npmjs.org/rea-agents/7.0.0)

Use the Linux x86-64 Kuna v1.1000 and IFRExtractor-RS v1.6.1 release assets with the existing Stage 55 pins. The new tool report records package and executable hashes, positive execution paths, and the REA-managed Ghidra socket failure. Run `scripts/run_rea_uefi.py` with the pinned FD and decoded-main files as in Stage 30. Pass the fresh output directory to `run_recovery_checks.py --rea-evidence`. [Kuna release](https://github.com/Noelo-Lab/kuna/releases/tag/v1.1000) · [IFRExtractor-RS release](https://github.com/LongSoft/IFRExtractor-RS/releases/tag/v1.6.1) · [Stage 30 commands](../STAGE30.md#reproduce-locally)

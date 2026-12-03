# Stage 53 — CCX provider dependencies and ordinary lookup callers

The provider GUID from Stage 52, 6ecf3bff-9436-49e3-b333-74dfcac7b904, is an actual CCX PEI dependency: the pinned AmdCcxZen5Pei DEPEX contains twelve GUID operands joined by eleven AND operations. REA 7.0.0 independently extracted four sections of the same FFS, including the matching 216-byte DEPEX and 38,016-byte PE. The raw FD and decoded-main stream have no literal GUID matches; the decoded AMD PEI stream has exactly three (SoC PE, CCX DEPEX, CCX PE). The earlier 489-image scan is rerun. These searches do not exclude dynamic GUID construction, other encodings, unavailable inputs or a provider outside the decoded inventory.

Two bounded CCX consumer slices were reconstructed in `models/amd_ccx_provider.c`:

- First lookup: status in EDI, nonzero diagnostic invocation (including warnings), unsigned maximum with incoming accumulated status. The saved stack field is only overwritten if the new status exceeds the previous accumulator; it is not necessarily initially equal to that accumulator.
- Paired lookup: first interface request with instance zero; a second distinct GUID request is made only if the first status has no error bit. Either error routes to the same native failure boundary. Both independent pointer outputs are tracked, including preservation when a fixture does not write an output. No subsequent interface dereference is simulated.

The additional later indirect-call slice has a static slot +4 reference through the earlier local interface under the reviewed stack-depth assumption. It is not a recovered method body or a claim about actual hardware. Ghidra 12.2 decompiled the two containing functions and agrees with GNU and LLVM on 53 selected instruction starts (40 in the two differential slices, 13 additional static starts). Each differential build visits all 40 selected starts. Across each build: 98 accumulator cases and 196 paired cases, plus two host guards; both strict GCC C11/UBSan builds agree. Two repetitions yield identical differential reports.

Evidence: [behavioral comparison](../verification/stage53-amd-ccx-provider.json), [REA, dependency and decoder audit](../verification/stage53-ccx-provider-evidence.json). Only hashes, scope and independently reconstructed host models are published. Synthetic external replies/diagnostic invocation are not provider implementation; subsequent hardware behavior and target source/linkage are unverified.

Reproduce behavioral tests with `python3 scripts/verify_amd_ccx_provider.py WORK/inventory`. The separate evidence generator `scripts/verify_amd_ccx_provider_evidence.py` accepts inventory, FD, decoded-main, local REA extraction report/directory and Ghidra log. The Ghidra script `PpiConsumerAudit.java` receives the three half-open address ranges recorded by the verifier. No proprietary binary or listing is published.

Next: verify the real original PEI core lookup service and compose it across CCX consumer boundaries using bounded synthetic descriptor tables.

Unified regression: 53 passes, four skips, zero failures. Both host builds linked all 78 registered exports. Skips: `stage12-native`, `stage19-speed`, `stage24-match`, `stage24-match-negative`.

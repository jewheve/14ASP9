# Stage 56 checkpoint 12 — AOD SMM storage and working-profile replacement

AodSmm independently locates the original SMM variable service and supplies `AodSetupStx` and its original GUID. Its native storage processing is separate from the AodDxe path. The downstream profile callback can replace a group of fields in the SMM working buffer after the original variable submissions. [Native paths](../../evidence/setup/paths-stage56.json) · [Earlier DXE route](STAGE56_BATCH8.md)

## SMM read and submission

| Original boundary | Scoped decision |
| --- | --- |
| `0x69ac`, `0x2180` | Register the original AOD name and callback. The local node records a storage name, callback and independently probed length. Verified callback table entries are part of the original module data. |
| `0x1ee4`, `0x1f62` | The first SmmGetVariable call has no data buffer. Exact EFI_BUFFER_TOO_SMALL enables allocation. The second call uses the same name and GUID. Nonnegative status, returned size at least `0x2c` and equality with the UINT16 length at the buffer start allow publication to the local node. The header minimum is scoped to this helper. |
| `0x207a` | Require a cached buffer and nonzero equal recorded and header lengths before submitting the primary variable under the original AOD namespace with attributes 7. |
| `0x20ec`, `0x2103` | A nonnegative primary return allows a second lookup of the SMM variable protocol and attempted submission of `AodSetupStxLast` with the same bytes and length. The second result does not replace the primary status used to reach the apply callback. |

The PSCN24WW protocol instance is bound by the original `ed32d533-99e6-4209-9cc0-2d72cdd998a7` and its native member offsets. The upstream EDK II header at `556dcfb466e9f05affeaff881d738807f8156d3c` corroborates the slot names. The firmware's policy and size checks derive from its own machine code. [EDK II SmmVariable protocol](https://github.com/tianocore/edk2/blob/556dcfb466e9f05affeaff881d738807f8156d3c/MdeModulePkg/Include/Protocol/SmmVariable.h)

## Working-buffer replacement

The apply dispatcher gives the same buffer to the registered AOD callback after the two SMM submission boundaries. At `0x6898`, the helper requires `+0x38` equal to 1. It also needs the cached platform descriptor and a nonzero descriptor capability byte at `+0x30`. With those predicates met, `+0x39` indexes the descriptor table. The table projection changes the working copy as follows.

| Coordinate | Original instruction | Scoped outcome |
| --- | --- | --- |
| `+0x198` VDDIO Ctrl | `0x68cd`, `0x6a34` | Replaced with 1. The later consumer takes its separate translation branch only for mode 1 or 2. |
| `+0x199` DIMM VDD Adjust | `0x691b` | Replaced with a descriptor-derived word. Both IFR questions at this shared coordinate refer to the same modified word. |
| `+0x19b` DIMM VDDQ Adjust | `0x6965` | Replaced with a separately decoded descriptor word. This coordinate also has two question variants. |
| `+0x19d` | `0x692a`, `0x6a40` | Receives the same derived word as `+0x199` and feeds the later mode-specific translation. The consumer uses the `+0x19d` copy. |
| `+0x1a2` VDD_MEM Control | `0x698b`, `0x699b` | Replaced with 1 or 0 according to the descriptor row. |

A selector other than 1 or an absent descriptor bypasses these replacements. A present descriptor with the capability byte zero produces EFI_UNSUPPORTED in the local helper. Its caller still uses the mode currently in the working copy. The reviewed in-memory changes follow variable submission and do not establish a later writeback. The fixture stops before hardware operations.

## Replay and continuation

The replay covers name and callback registration, the SMM ABI at the probe and both write boundaries, status and returned-header classes, the profile gate and the mode classes. Independent GNU and LLVM decoding checks the scoped original instruction windows. The variable query retains related question context and limits its verified access rows to the requested variable identity and its storage aliases. The snapshot reader, origin and live contents of the profile descriptor, applied hardware response, and effective reboot behavior remain open. Resume at AodSmm `0x8100` for the descriptor producer and at the common post-profile consumer `0x7024`. [Native replay](../../verification/stage56-checkpoint12-setup.json) · [Unified replay](../../verification/stage56-checkpoint12-suite.json)

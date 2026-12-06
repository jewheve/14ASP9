# Stage 56 checkpoint 8 — Recovery confirmation, IPv6 readback and AOD DXE

The reviewed native routes cover BdsDxe, H2OFormBrowserDxe, Ip6Dxe and AodDxe. One additional IFR question reaches a proved field consumer. The firmware-side Cloud confirmation and the IPv6 and AOD storage steps have separate eligibility, service and persistence boundaries. [Native windows and callable edges](../../evidence/setup/paths-stage56.json)

## Cloud consent path

BDS `0x951b` locates the original H2O dialogue GUID `3634b8f9-d032-4f21-a989-31adf05f0012`. H2OFormBrowserDxe publishes that GUID at `0x349d` with protocol member zero assigned to `0x1372c`. BDS supplies mode 11 and the fifth argument points to its local key-result structure. The handles and string tokens are independent of the Cloud Setup setting. The BDS package at PE offset `0x30db4` provides the privacy and data-wipe headings. The browser package at PE offset `0x32784` supplies the Agree and Cancel labels used by mode 11. The verifier checks these exact tokens and byte hashes.

| Original decision | Result |
| --- | --- |
| H2O dialog returns a nonnegative result and control index zero | H2O writes scan zero and Unicode `0x000d` into the result. |
| H2O dialog reports another control or a negative result | H2O writes scan `0x17` and Unicode zero. |
| BDS receives a nonnegative result with the Enter character | It can continue to FV2 enumeration at `0x966d` and the previously verified conditional CbmrApp LoadImage and StartImage path. |

This joins the producer and consumer of the previously unnamed BDS output word. The serialized Boot option's selection and upstream board-context eligibility still require evidence. The native confirmation flow establishes a real consent boundary inside the firmware. [Application inventory](../../evidence/setup/app-interfaces.json) · [Entry points](ENTRY_POINTS.md)

## IPv6 name and native startup read

The earlier checkpoint incorrectly identified `eth%d` as the variable name. Ip6Dxe formats that string into the display-name field at IPv6 instance `+0x20`. The persistence calls instead use the pointer at instance `+0x468`, equal to parent network object `+0x1050`. Initialization calls `0x130e8` through `0x1317` with that output pointer. The native formatter builds a UTF-16 name from the controller's link-layer address bytes and adds a VLAN suffix when applicable. The same pointer reaches startup and writer paths. The evidence stores the variable family ID and GUID without storing any actual interface identifier. Compare EDK II `NetworkPkg/Library/DxeNetLib/DxeNetLib.c::NetLibGetMacString` and `NetworkPkg/Ip6Dxe/Ip6ConfigImpl.c::Ip6ConfigInitInstance` at commit `556dcfb466e9f05affeaff881d738807f8156d3c`. [EDK II source](https://github.com/tianocore/edk2/tree/556dcfb466e9f05affeaff881d738807f8156d3c)

| Native access | Predicate and effect |
| --- | --- |
| `0x76f5` GetVariable probe | Null output and initial size zero. Only exact EFI_BUFFER_TOO_SMALL reaches allocation. |
| `0x7748` GetVariable | Uses the same generated name and protocol GUID. Nonnegative status can proceed to a checksum over the returned length. |
| `0x776b` and later restore | A passing checksum opens the per-instance IAID and data-item restore path. The item table includes the previously traced policy, DAD and interface ID records. |
| `0x786a` SetVariable | The reviewed cleanup branch attempts removal with zero length and null data and returns EFI_NOT_FOUND. |
| `0x95c6 → 0x7898` | EFI_NOT_FOUND from startup restore can lead to initial serialization. The separate consumer writer at `0x79f2` uses the same name and GUID. |

The original startup reader is established. The target adapter's initialization sequence, which network data are reapplied, and actual readback from NVRAM after reboot remain open. [Variable family and lifecycle](../../evidence/setup/runtime-variables.json)

## AOD allocating reader and writer

`AodDxe` uses runtime GetVariable with the literal name `AodSetupStx` and GUID `5ed15dc0-edef-4161-9151-6014c4cc630c`. `0x6b2e` probes the size. Exact EFI_BUFFER_TOO_SMALL starts allocation. `0x6bba` issues the second read. A nonnegative result with a matching returned length and little-endian header word publishes the result via the original pointer argument. A negative second result or rejection by the reviewed length gate clears the output and returns EFI_NOT_FOUND. The native replay checks successful and warning status with a size-valid 786-byte object.

The local AOD readers at `0x9dfd` and `0x9e89` are separate fallback results after an upstream policy call is missing or negative. At the first site `+0x38` matches question `Q:decoded-main:df5773`, an unnamed numeric field in the reviewed declaration. The second site reads `+0x39`, which lacks a matched IFR coordinate in this declaration. The anchored raw p-code replay found both one-byte origins under its exact-success reader model. The Ghidra native fixtures independently execute the warning case with a supplied valid buffer and show the field reads. This contrast identifies the instrumentation boundary for other readers.

A separate sequence at `0xe504` obtains the working buffer, changes it using helper `0xe2ec` and passes its header length to the writer at `0x6c18`. Runtime SetVariable at `0x6c6f` submits the primary variable with attributes 7. With a nonnegative primary result and an enabled second-write flag, `0x6cc8` attempts a second named write under `AodSetupStxLast` using the same GUID, buffer and byte count. The caller receives the saved primary status. Effective acceptance of either write, the later snapshot reader and hardware effects remain open. [Lifecycle evidence](../../evidence/setup/lifecycle.json)

## Replay and next edges

The native audit replays H2O control return encoding, IPv6 startup request and validation predicates, and AOD namespace arguments, read result, fallback bytes and writer ordering. The name correction is covered by the shared name's native initialization and caller offsets. Start the next Cloud pass from the producer of the selected HBLO object and the dynamic Boot Menu filter. For AOD follow the staged fields in `0xe2ec`, the later `AodSetupStxLast` consumer and the SMM dispatcher service provenance. For IPv6 continue with archived Commit converter `0xe958`, the startup restoration of the individual table entries and network policy consumers. [Offline replay](../../verification/stage56-checkpoint8-setup.json) · [Unified verification](../../verification/stage56-checkpoint8-suite.json)

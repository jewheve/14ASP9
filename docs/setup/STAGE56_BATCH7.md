# Stage 56 checkpoint 7 — Cloud Recovery and IPv6 browser settings

The evidence covers four original executing modules and five paths. Cloud Recovery now has a proved firmware-side option producer and a conditional BDS application launch. The IPv6 browser has a general Save action, separate manual editing actions, and a per-interface variable write path. Board menu visibility, live service results and reboot retention remain open. [Entry map](ENTRY_POINTS.md) · [Open records](UNKNOWN.md)

## Cloud Recovery

The original question `Q:decoded-main:ed62c1` declares enabled 1 and disabled 0 at `Setup +0x293`. Its IFR conditions remain separate from the native gate. Three callers prepare the same 700-byte named request and inspect the returned buffer at the same offset.

| Module | Producer call | Reader and byte test | FV2 ReadFile and LoadImage | Option helper |
| --- | --- | --- | --- | --- |
| BdsDxe `PE:decoded-main:13ac30` | `0x1bf96 → 0x233e0` | `0x23434 → 0x14108`, `0x23439` | `0x23543`, `0x235a2` | `0x1c024` |
| BootManagerDxe `PE:decoded-main:3cc210` | `0x9a48 → 0xe3f8` | `0xe44c → 0x599c`, `0xe451` | `0xe55b`, `0xe5ba` | `0x9af4` |
| BootMaintDxe `PE:decoded-main:3edda0` | `0x10f24 → 0x16948` | `0x1699c → 0xba30`, `0x169a1` | `0x16aab`, `0x16b0a` | `0x10fd0` |

Each original producer builds GUID `3edbaac4-5017-4870-8cc4-721f9ef1974f` from four immediate dwords. It supplies the reconstructed bytes to FV2 ReadFile and to an appended firmware-volume file path node. A zero Setup byte returns EFI_UNSUPPORTED. Every nonzero byte reaches an existing-option search for the exact description. A match returns success without enumerating volumes. With a missing description, the caller probes volume handles and passes the path to LoadImage. A negative load status can advance the handle loop. A nonnegative load reaches the option helper. The caller does not test the Setup wrapper status before using the output byte. The fixtures control the supplied byte when modeling a warning or error, so they establish the caller's branch without assigning any value to an unwritten buffer.

The BDS option helper at `0x1c024` obtains the original firmware-volume handle's path and may transform that path. The two optional data bytes are ASCII `RC`. It reaches the common writer at `0x1c510`, which attempts a global `Boot####` write at `0x1cb44`. With a nonnegative result and a clear existing-option flag, processing can reach the separate `BootOrder` write at `0x1cd0f`. Both calls request attributes 7. Evidence distinguishes that refreshed handle path from the temporary FV-file load path. It also distinguishes the producer's load status from variable-service results.

A separate route enters `0x8e24` via the BDS boot-object dispatcher `0xad20`. The object gate is signature `HBLO` and a discriminator of 1 at `+0x21`. The fallback requires a nonnegative result from the earlier service and output word `0x000d` at the original `0x963e` test. It finds the same file through FV2. After exact-success LoadImage at `0x9766`, the saved handle reaches `0x8afc` at `0x97da`. That helper checks the LoadedImage protocol and can call StartImage at `0x8ca6`. Which live event produces the boot object and which provider chooses the word are still open. [Native paths](../../evidence/setup/paths-stage56.json) · [Application records](../../evidence/setup/app-interfaces.json)

```mermaid
flowchart TD
    setup["Setup byte +0x293"] --> duplicate["Description lookup"]
    duplicate -->|Missing| fv["FV2 and LoadImage"]
    fv -->|Nonnegative| record["Boot option writer"]
    event["Boot object and service word"] --> fallback["BDS FV2 fallback"]
    fallback -->|Exact load success| launch["LoadedImage and StartImage"]
```

Lenovo document HT518390 describes a Cloud Recovery entry in the Boot Menu for its covered products. Lenovo's 14ASP9 download page independently identifies the exact PSCN24WW update and matching updater SHA-256. Neither document confirms live Cloud Recovery eligibility for this platform and release. The previous complete-literal sweep is retained as a historical observation. It reports the literal inside CbmrApp. This checkpoint verifies native callers which construct it as four chunks. The Front Page root request is still open. [Lenovo connected recovery](https://support.lenovo.com/ca/en/solutions/ht518390) · [14ASP9 firmware release](https://support.lenovo.com/us/en/downloads/ds570271)

## IPv6 Save, Commit and Discard

The original initialization at `0x95dc` binds SetData at `0x8ed8` in the IPv6 object, and `0xf893` binds the HII callback at `0xf3fc`. The browser submits a 1,592-byte layout. The previously audited member `RouteConfig 0xedec` only validates its routing header and advances Progress. The callback uses a separate path.

| Context in Ip6Dxe `PE:decoded-main:b880a8` | Original behavior |
| --- | --- |
| Action 1 with question `0x105`, Save Changes and Exit | Policy at browser +4 maps 0 to protocol 1 and 1 to protocol 0. Every other DWORD preserves the working value. DAD count at +8 is copied. The calls at `0xf5cf`, `0xf5ea` and `0xf606` send policy, DAD and the working eight-byte interface ID in that order. |
| General Save results | A negative status stops before later calls. Earlier successful calls can already have changed state. With three nonnegative results the callback requests submit. This request follows the service results and remains separate from nonvolatile persistence. |
| Native SetData handlers | The policy handler `0x7b6c` requires four bytes and checks the existing policy. The DAD handler `0x7cbc` requires four bytes and writes a changed DWORD without a narrower range test at that handler. The ID handler `0x7b24` requires eight bytes. The dispatcher normalizes a handler's EFI_ABORTED to success without taking that handler's persistence branch. |
| Action 1 with questions `0x101–0x104` | Interface ID is parsed into an eight-byte working field. The address, gateway and DNS UTF-16 fields at +0x3e, +0x23c and +0x43a go through `0xe330` with distinct list and count pointers. |
| Action 1 with question `0x106` or `0x107` | Commit calls the advanced converter `0xe958`, then calls `0xee6c` after a nonnegative conversion and requests browser action 4. Discard clears the three staged lists and counters and requests action 5. Full per-list validation and persistence still need a separate audit. |

When the actual per-type handler succeeds, `0x8fde` can reach the serialization routine `0x7898`. That routine derives its destination from the local interface context and the IPv6 GUID. Checkpoint 8 verifies the exact controller-derived name and corrects the earlier `eth%d` interpretation. An optional protocol lookup can suppress the local serialization branch. In the branch that serializes, `SetVariable` at `0x79f2` requests attributes 3. The serializer returns the writer status, and the dispatcher preserves its earlier status across that call. A successful browser callback therefore does not prove the writer accepted the bytes or that a later boot restored them. [IPv6 lifecycle and open records](../../evidence/setup/lifecycle.json) · [Generated variable identities](../../evidence/setup/runtime-variables.json)

For labels and widths, compare EDK II `MdePkg/Include/Protocol/Ip6Config.h`, `FormBrowser2.h` and `FirmwareVolume2.h` at commit `556dcfb466e9f05affeaff881d738807f8156d3c`. The native callback was also compared with `NetworkPkg/Ip6Dxe/Ip6ConfigNv.c::Ip6FormCallback` at that commit. These references explain ABI and names. The PSCN24WW instructions and IFR supply the vendor behaviors. [EDK II source snapshot](https://github.com/tianocore/edk2/tree/556dcfb466e9f05affeaff881d738807f8156d3c)

## Replay and next original edges

The unified report records module SHA-256 fingerprints, exact file offsets, native instruction widths and scoped fixture counts. The four new Ghidra Headless scopes exercise three copies of the Cloud gate, the BDS word and FV-node construction, IPv6 action dispatch, argument order, warning and failure positions, and local policy and DAD consumer checks. Queries for `BootOrder`, `Boot%04x` and `V56-IP6-INTERFACE-CONFIG` report the exact reviewed writer call sites. [Native report](../../verification/stage56-checkpoint7-setup.json) · [Unified report](../../verification/stage56-checkpoint7-suite.json)

Continue the Cloud BDS predecessor from the provider of the word at `0x95d9` and from the consumer of the serialized option. Continue IPv6 from `0xe958`, then `0x76b0` for early per-interface variable restoration. Follow the unresolved Front Page root through its distinct BDS service and notification producers. Keep independent reader status handling and board applicability on their own evidence axes.

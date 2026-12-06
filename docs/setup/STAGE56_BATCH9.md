# Stage 56 checkpoint 9 — Front Page enrollment and SystemConfig shadow buffers

BDS and FrontPageDxe resolve the same private checkpoint list. BDS triggers the callback that enrolls the Front Page HII package. In a separate original path, H2OFormBrowserDxe mirrors edited SystemConfig bytes between browser storage contexts. The replay uses original instructions for all three modules. [Native paths](../../evidence/setup/paths-stage56.json) · [Offline replay](../../verification/stage56-checkpoint9-setup.json)

## Front Page enrollment

| Decision or service | Evidence and effect |
| --- | --- |
| Resolve the common checkpoint list | BdsDxe variable at `0x37be0` and FrontPageDxe at `0x1d9648` obtain the list through `f4540d21-18c6-4e74-bc2d-3c6fa08d8bc6`. Their own initialization code can publish the list if its lookup fails. |
| Register and trigger | FrontPageDxe at `0x517` registers its `0x1edc` callback at priority 8 using GUID `d74ef78e-c75b-4786-ba79-d2c2b6725250`. BDS submits the same GUID at `0x2fda` and dispatches the shared list at `0x132c0`. A negative registration status blocks the separate LoadFile publication in the Front Page entry function. |
| Run an eligible list node | At `0x133fa`, BDS passes the owning registered node as callback context and skips nodes marked for removal. The Front Page callback requests removal and goes through enrollment with flag 1. When dispatch is active, removal marks the node for disposal at the end of the dispatch. |
| Enroll and cache a package | The Front Page callback locates its browser protocol at `0x158c` and can attempt publication and HII AddPackages at `0x1602`. A nonnull result is cached at `0x1d7a88`. |
| Open Front Page | LoadFile at `0x1eb8` checks the cached package handle and proceeds to the internal display routine only when it exists. The root LoadFile request producer remains open. |

```mermaid
flowchart TD
    enrollment["Front Page callback registration"] --> shared["Shared checkpoint list"]
    bds["BDS checkpoint trigger"] --> shared
    shared --> callback["Front Page enrollment callback"]
    callback -->|Browser protocol present| hii["HII package handle"]
    hii -->|Nonnull| dispatch["Front Page LoadFile display path"]
    request["Unresolved root request"] -.-> dispatch
```

Lenovo's first-edition model guide documents Novo entries for firmware Setup, boot device selection and Windows startup options. The behavioral evidence in this checkpoint ends at internal enrollment and display eligibility. The supported-entry and runtime-visibility axes remain UNKNOWN for Front Page. [14ASP9 support manuals](https://pcsupport.lenovo.com/us/en/products/laptops-and-netbooks/yoga-series/yoga-pro-7-14asp9/document-userguide/doc_userguide) · [Model guide mirror](https://device.report/m/e04e4973b9109a652fbe41717c93211121f82ebc76f19ebf96d85a77e1245bba) · [Interface inventory](../../evidence/setup/interfaces.json)

## SystemConfig shadow propagation

H2OFormBrowserDxe `0x5cb0` recognizes a descriptor by kind, both halves of the original GUID, and exact UTF-16 name `SystemConfig`. The browser invokes the same predicate for the current and peer descriptors. When the current question object has the required member at `+0x270`, the copy loop can forward changed input to another matching descriptor. At `0x7afb` the browser skips a target if the edit starts at or beyond its declared length. The native copy at `0x7b3d` receives the smaller of the requested edit length and remaining target capacity. It skips zero length and coincident pointers.

The 230-byte and 700-byte declarations have the same name and GUID. The original branch handles them with each target's own length. The emulation tests both representations, including a six-byte edit at 226 that projects four bytes into a 230-byte target and six into a 700-byte target. This covers the shared edit mechanism independently of which forms are visible. Persistence of EFI variable `Setup` still follows the existing SetupUtility path and its service return. [Variable map](VARIABLE_MAP.md) · [Native storage path](../../evidence/setup/paths-stage56.json)

## Continue from these native boundaries

For Front Page, follow the source supplying the device path at BDS `0x4926` and `0x91c9`, using the now-verified cached HII enrollment as a separate precondition. Continue browser storage propagation from `0x7b3d` and the field descriptor constructor at `0x9bda`. Join each concrete field to the save handler and the downstream consumer independently. Previously analyzed types, callback counters and board observations retain their scope. [Unified replay](../../verification/stage56-checkpoint9-suite.json)

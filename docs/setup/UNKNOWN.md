# Stage 55 unresolved evidence

[Stage 55](../STAGE55.md) · [Machine-readable open findings](../../evidence/setup/unknowns.json)

| ID | Open question | Most specific current evidence |
| --- | --- | --- |
| `U55-DYNAMIC` | Complete installation, removal, dynamic form generation, priorities and displayed handles by entry route. | Known register and remove paths, 312 static Ref records, transition nodes and GUID-label inventory. The deployed HII database was not sampled. |
| `U55-HOTKEY` | Board event trigger, authorized F2/F12/Novo paths, EFI firmware-UI request and internal boot entry selection. | BDS FV dispatch, Novo ShowForm and LoadFile implementations. Confirm the precise keyboard/EC and OS bit-0 edges. |
| `U55-MFG` | Default, boot-time writers, authorized manufacturing/engineering/service entry and runtime recomputation. | CrbItem H2O reader plus SMM writer, two profile tables, and an independent MfgMode reader and writer. |
| `U55-PERSIST` | General save, reset and application paths for all question IDs. | The verified SystemConfig/Setup route and selected AMD PCD and CPM policy consumers. |
| `U55-PMF` | Complete board gating, runtime `$AE0`, OEM policy data and live table installation. | Package registration and cleanup, static byte-to-policy projections and Stage 14 AML cases. |
| `U55-AOD` | PBO capability producer, runtime persistence, and precedence after the matched IFR and PEI predicates. | Exact IFR question/storage identities and a native PEI reader and PCD writer. |
| `U55-CBS` and `U55-PBS` | Complete consumers of TjMax, PPT, STAPM, STT, SmartShift, charger and graphics controls. | Static defaults, registration and literal/operand evidence. |
| `U55-THERMAL` | Actual SMU response, competing policy order and physical fan, battery and charger effects. | One SMU command path and one CPM/ACPI policy path, plus historical EC and OS observations. |
| `U55-HII` and `U55-PROVIDERS` | Complete discovery of proprietary packages, dynamic lists, unsupported IFR constructs, opaque carriers, flow of non-IFR modules and indirect callers. | All 14 recognized streams were scanned for scoped standard forms. All 489 known PE images were checked against the selected probes. This establishes the tested denominator only. |

## Disagreements investigated

- Stage 8 validates 142 standalone string candidates. The Stage 55 wrapper walk finds a 9,536-byte string package inside the Broadcom generated array. Its language tag is x-UEFI, which the Stage 8 scanner rejects at the language-header predicate. The length and type agree with the enclosing sequence. Its individual strings are outside the Stage 8 count.
- Global IFR string-ID matching can join a FormSet to an unrelated package with the same IDs. The independent LongSoft decoder reproduced the opcode layout, while its candidate outputs for Boot Manager could title it with an unrelated device string. The database records ambiguity or links the known package from the registration operands. Independent layout agreement covers 19,025 opcode ranges.
- AMD PBS and AMD CBS appear in the longer profile and are excluded by its limited counterpart. The presence of the same standard class in RAIDXpert2, PMF, AOD and RAM Disk does not add them to those profile tables. DeviceManager's separate class-driven route has its own eligibility and registration prerequisites.
- An initial PEI reading treated BL as the zero from function entry and EBP as the first namespace pointer. The intervening pushes and register assignments load BL with 2 and EBP with the same AMD namespace used by NBIO. The corrected input register slices and GUID byte ranges are in the instruction audit.
- GNU prints some negative 64-bit RIP displacements as unsigned hexadecimal. Handling that representation recovered backward references in the Broadcom driver, including the last reviewed static FormSet registration. LLVM now agrees on all 2,600 selected xref instruction widths.
- The literal scan and the GNU/LLVM reported instruction lengths agree for the mapped candidates. Independent instruction-length agreement cannot turn preferred-VA operands in IA-32 code into proven pointer flow. Reviewed ranges require the separate data and call-path evidence.
- The historical Ghidra 8051 carry/borrow conflict and the contradictory telemetry paths retain their original scope. Stage 55 does not convert any of these into a verified 14ASP9 live fan reading.

All items remain within Stage 55. The current data supports static lookup without re-extracting the image. Closing a row requires the specific additional executable or authorized runtime evidence named above.

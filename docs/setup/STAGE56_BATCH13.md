# Stage 56 checkpoint 13 — ACPI submission and AOD APOB origin

[Original native evidence](../../evidence/setup/paths-stage56.json) · [Native replay](../../verification/stage56-checkpoint13-setup.json) · [Unified replay](../../verification/stage56-checkpoint13-suite.json)

| Native boundary | Verified effect |
| --- | --- |
| AcpiSupportDxe 0x79e and 0xe60 | The module installs its first ACPI Table method at 0xe60. The same GUID and member receive the previously reviewed Camera and UPEP SSDT submissions. Valid arguments require nonnull table and key pointers and matching supplied and header lengths. |
| AcpiSupportDxe 0x21d8 and 0x44d0 | Dispatch the private table checkpoint on a working copy. Action 2 and a resulting length no greater than the input length choose the candidate. The chosen pointer reaches list insertion, checksum handling, publication and conditional notification. |
| OemAcpiPlatform 0x9c4 and AcpiOverride 0xc54 | Both modules register under the provider's shared checkpoint GUID and namespace, and may request adoption of their edited copy. OemAcpiPlatform skips its exact Hetero OEM table-ID exemption. Camera and UPEP are eligible for OEM field changes. AcpiOverride treats SSDT separately from SCTT and can rewrite the OEM ID, table ID and revision. |
| OverrideAcpiTable 0x680 | This independent first-member wrapper rewrites a matching DSDT marker. The reviewed SSDT inputs proceed to its saved provider with their table pointer and length preserved. |
| AodSmm 0x8100 and 0x6b2c | The profile selector looks up the same APOB GUID HOB established in Stage 30, follows its payload address and selects an instance-zero record under the native pair of identifiers. The producer requires the descriptor capability byte before delivering it to the post-submit working profile. |

The two OEM checkpoint callbacks can change overlapping ACPI header fields. Their runtime registration order, final board acceptance and observed ACPI contents after boot or resume remain open. These findings scope the metadata writers and the conditions between the earlier AML submissions and possible publication. [Setup unknowns](UNKNOWN.md#checkpoint-13)

Continue ACPI at AcpiSupportDxe 0x4606 for selected subscriber instances and at 0xe36 for the final ACPI configuration-table submission. For AOD, start at the actual APOB HOB payload and the recorded descriptor capability check, then follow AodSmm 0x7024 and seek the independent snapshot reader. [Stage 30 HOB writer](../STAGE30.md)

The published main at session start was `06eca543b8e117df37ded265de263feab60e1fc7`. The historical local research summary mentioned higher counts without its underlying evidence in that commit. Current counts are derived from the versioned artifacts, and the historical summary is retained verbatim. [Toolchain replay and reconstruction](STAGE56_BATCH6.md) · [Restored tools report](../../verification/stage56-checkpoint6-tools.json) · [Historical research summary](STAGE56_RESEARCH_UPDATES.md)

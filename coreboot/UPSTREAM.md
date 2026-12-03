# Upstream inspection (historical, partial)

**Archived research:** the coreboot port was canceled after Stage 54. This note is retained for provenance and possible background reading; it is not an active workstream. See [active research direction](../docs/RESEARCH_DIRECTION.md).

Read coreboot main src/soc/amd/glinda/Kconfig blob d08774a008fdc284c28b282501e901f25c83611b and Makefile.mk blob 1184f3d48af33f83e4bed030725493e7cb96ae55. Kconfig selects FSP2.0 and AMD common blocks for GPIO, I2C/I3C, eSPI, PSP, SMU, SMM; default VBIOS references AMD blobs. Makefile stages include early FCH/eSPI, FSP-M, FSP-S and ACPI. Board-specific GPIO, memory configuration/APCB, EC and thermal specification remain unknown. Lenovo Kconfig blob 2ffbaab85f34128b27a800f11edfd535e384da0e loads board-specific Kconfig via wildcard; board tree inventory not verified. No claims of board support or build. Upstream main is mutable; blob SHA identifies inspected files.

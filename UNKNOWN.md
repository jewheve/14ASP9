# Unknowns
- Live SPI image, actual device firmware version, update authenticity, physical address mapping.
- Overlapping FV headers, PEI/SEC/recovery coverage, NVRAM content and schema.
- EC payload location, architecture, fan RPM/PWM, temperature thresholds and protections.
- AMD PSP/SMU/AGESA components and external dependencies, full security policy.
- HII/IFR consumption paths, AML runtime installation, all function and timing equivalence.
- Full REA CLI/MCP and upstream file identity, current coreboot board tree.

One reconstructed helper exists, but timing, MMIO semantics, full ABI and direct binary differential verification remain unknown.

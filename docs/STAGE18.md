# Stage 18 — board PMC2 resources and AML reply framing

Started at main `4de37c17804a3d8c7d3879dd9775a11d23dc1e14`. The PSEC24WW image and PSCN24WW DSDT match the pinned stage 17 and stage 14 hashes.

## EC and host evidence

- Bank 1 CODE `0xca38` walks 27 register/value pairs at common-bank CODE `0x537d`. The path loads each pair with MOVC and supplies the two bytes to the EC2I interface. The common code stub at `0x4248` loads the routine address and enters the bank-switching helper at `0x3714`. Within this table, logical device `0x12` receives `0x70=0` and `0x30=1`, consistent with PMC2 enabled with no nonzero IRQ programmed in this table. This table contains no writes assigning I/O bases for that device. The logical device identity and configuration layout were cross-checked against ITE's [IT81202 §6.3](https://www.ite.com.tw/upload/2024_01_23/6_20240123162204gq4mc18f22.pdf#page=111) and coreboot's related ITE code in `src/ec/starlabs/merlin/ec.h` blob `b9c43d7104ce9728a4b88e8038b83ae501b118e9` and `ite.c` blob `90920a0629c69cfec38743c789bdc7a0b802149c`.
- The exact Lenovo DSDT's `\\_SB.PCI0.LPC0.EC0.CMDE` SystemIO region starts at `0x62` and is 11 bytes long. Its packed fields resolve to `EC62`, `EC66`, `EC68`, and `EC6C` at the corresponding I/O addresses. For channel 2, `WIBE` and `WOBF` poll input/output status bits in `EC6C`, and `WOBE` drains responses from `EC68`. These fields match the standard legacy PMC2 addresses listed for related ITE chips and identify this board AML's intended second host channel. The `PNP0C09` device's Linux-enumerated resource method `_CRS` lists the first channel's `0x62/0x66` separately.
- `EC0.ECMD` uses `EC6C` for the command and `EC68` for a nonzero non-sentinel argument. When returning a result it treats the first reply byte as the number of following bytes and copies that many to a 30-byte buffer. The stage 17 two-byte fan reply has no length prefix. No invocation of the `EC0.ECMD` method was found in the 84 disassembled static tables. Two other raw `ECMD` occurrences in the DSDT are a field declaration and an IndexField operand in a different namespace.

The combined ITE family documentation, exact EC configuration and exact Lenovo AML fix the **intended** host-side addresses. Actual SoC decode, runtime table publication, driver ownership of the mailbox, and live readings remain unverified.

## Original AML simulation

The verifier extracts the complete original `ECMD` MethodOp at DSDT file offset `0x5c7c` and loads it in the original namespace under ACPICA with synthetic integer fields and wait methods. No operation regions are declared in the fixture. The simulated handler obtains a fresh two-byte reply for each evaluation.

| First reply byte | Observed original AML behavior |
| --- | --- |
| 0 | Consumes one byte and returns a zero-filled buffer. |
| 1 | Consumes both bytes and returns a buffer containing only the second byte as payload. |
| 2 or 255 | Consumes both available bytes, asks for a third, and returns integer 1 when the mocked wait reports exhaustion. |

The four cases establish a framing mismatch for this apparent ACPI route to the fan reply. They do not measure real timeouts or prove the writability or availability of host ports under Linux. A suitable read path must consume two bare reply bytes and preserve synchronization with vendor firmware or the current driver. The project has not installed a driver or read the hardware.

```fish
python3 scripts/verify_pmc2_acpi.py ../work-inventory/inventory ../WinPSCN24WW.fd /path/to/iasl /path/to/acpiexec
```

Next verify live firmware identity and existing OS resource ownership, and complete the original EC arithmetic verification before converting sampled words into confirmed RPM. Continue tracing banked control flow and board initialization offline wherever possible.

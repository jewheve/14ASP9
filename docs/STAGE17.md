# Stage 17 — PSEC24WW EC image and two fan reply channels

Started at main `d21dc6224b13651bafa6d32e25efc9aec9402cb9`. The root updater, previously extracted FD, and decoded main stream match the pinned hashes. Inside the FD, the ITE image begins at file offset `0x268370` and occupies 128 KiB through `0x288370` exclusive. Its SHA-256 is `b9145f23558549d16489fce4279b498d5f45049539584c6d8f117a2f1e638a5c`. It occurs once byte for byte in the FD. The identification follows the ITE header string, the adjacent uniform fills, seven MCS-51 vector slots, and the metadata in the following 32 KiB region. The metadata names Lenovo, Huaqin, AMD Strix Point, project NB6767D, EC version `01.24.00.00`, and release `PSEC24WW`. These are image labels. The exact chip suffix, live version, and physical placement remain unmeasured.

The region has four 32 KiB pieces. To analyze one bank at a time, map the first piece to logical CODE `0000–7fff` and one of the remaining pieces to `8000–ffff`. This layout agrees with [ITE IT5570 v0.3.1 §3.2](https://datasheet13.com/download.php?file=IT5571E-128#page=6). Ghidra 12.2 with `8051:BE:16:default` independently decoded all seven vector targets in each view, including the reset jump to `0x0070`. It also decoded the selected fan and PMC functions. Each analysis view repeats common code, and fixed-bank imports can misidentify cross-bank calls. Keep the raw payload, views, and exports local.

## Tachometer acquisition

Bank 1 CODE `0x94be` iterates twice. It indexes records in the common-bank table using a 21-byte stride. Each record contains tagged XDATA pointers, which `0x6f91` loads with MOVC and `0x6b2a` dereferences with MOVX when tag 1 is present. The first two read pointers in each record are adjacent and are loaded high byte first. The original stores the processed words in high-byte-first XDATA fields.

| EC channel | Tachometer counter high / low | EC speed word | Selector in the EC reply handler |
| --- | --- | --- | --- |
| First | `0x181f` / `0x181e` | `0x8700` | `0x18` |
| Second | `0x1821` / `0x1820` | `0x8702` | `0x19` |

The register names agree across [ITE's IT8512E/F PWM map](https://www.alldatasheet.net/html-pdf/1132027/ITE/IT8512E/21452/311/IT8512E.html) and the related IT83xx source in `coreboot/chrome-ec`, `chip/it83xx/registers.h` Git blob `17af34ae315b7f3e967da90a942cf7aba9b54369`. Those sources describe related ITE peripherals. The pointer tuples, MOVX instructions, and index arithmetic are direct evidence from PSEC24WW. For nonzero counts, the routine loads dividend `0x20e6da`, calls an integer-division helper, stores a two-byte result, and has a clamp at 10,000 on the stored word. For zero counts, it stores zero. The pulse-to-RPM calibration, all division/truncation edge cases, and correspondence of channel numbers to physical fan locations remain unverified.

## PMC reply path

The bank 1 input handler at CODE `0xa954` reads status at XDATA `0x1510` and input at `0x1514`. The active command dispatch through CODE `0xa83f` associates command `0xd5` with a jump stub at `0xa89c`, which jumps to the read handler at `0xa44e`. The selected subcommands read the two speed words, sending their low and high bytes in that order through helpers `0x9d73` and `0x9d6d` to XDATA `0x1511`. The internal layout agrees with [ITE's IT8512E/F PMC map](https://www.alldatasheet.net/html-pdf/1132027/ITE/IT8512E/8894/129/IT8512E.html) and Zephyr's `drivers/espi/espi_it8xxx2.c` blob `c5339f6c3a2fb46425d181ddfa15899ca8e77880` for PMC2 status, output and input. These are EC-side XDATA coordinates. The operating system's host resource assignment and driver binding are still open.

The pinned interpreter exercised the original response instructions for all 65,536 stored words on each channel against two compiled C model builds, with the other channel holding a different value. The test checks 262,144 comparisons in total. Its simulated PMC is immediately ready and timer expirations are outside its scope. No hardware, new full-function equivalence, or live fan readings were involved. The standard `PNP0C09` instance in the extracted DSDT describes its own resources. Equating those resources with this second PMC would require board-specific evidence.

## Reproduce

```fish
python3 scripts/inventory_ec.py ../WinPSCN24WW.fd --local-views ../ec-views
python3 scripts/verify_ec_fan_reply.py ../WinPSCN24WW.fd
```

For Ghidra, import the views separately using `-loader BinaryLoader -processor 8051:BE:16:default`. Use `-scriptPath scripts -preScript SeedEc8051.java 0000 0003 000b 0013 001b 0023 002b` for the common vectors, and add `94be a44e a954 9d73` to the bank 1 import for this path. Then pass `-postScript FirmwareDecompile.java /path/to/local-export` for local review. Validate actual bank transitions before joining function graphs. Next establish how PSCN24WW configures the host PMC2 resources and find an OS-side caller that consumes these two reply words.

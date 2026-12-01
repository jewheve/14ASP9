# Stage 16 — Lenovo WMI fan input on PSCN24WW

Started at main `c80d1258980e79a2da4a4bc0aaa0bffaef19ef6b` and reused the hash-pinned DSDT and AML inventory from stage 14.

## _WDG and Linux linkage

The DSDT at decoded-main offset `0x11145e8` defines `\\_SB.GZFD`. Its `_WDG` NameSeg is at table offset `0xdcc1`. The AML buffer contains five 20-byte descriptors. Original descriptor offsets, object selectors, flags and instance counts agree with iASL. The two selected descriptors have one instance each and method flag 2.

| Linux family | DSDT object | Result for the examined AML |
| --- | --- | --- |
| Lenovo Other Mode | `GZFD.WMAE`, GUID starting `dc2a8805` | Has the GUID and a callable method. All four RPM reads derived from the upstream driver returned no object in the ACPICA simulator. |
| Lenovo Gamezone | `GZFD.WMAA`, GUID starting `887b54e3` | Has the GUID. The DSDT implementation branches only on method ID 4, which is the Gamezone GPU overclock capability query. The fan mode methods in the upstream Gamezone driver are separate. |
| Capability Data 00, 01 and Fan Test | No matching raw GUID in 84 extracted AML tables | The reviewed upstream Other Mode driver requires a matching capability record to expose a fan channel. These tables give no such record for that driver. |

Source references inspected:

- Linux `drivers/platform/x86/lenovo/wmi-other.c`, blob `bd64e7b44669db684145298ae088dd2c7f539d29`. `lwmi_om_hwmon_read` calls the get branch of `lwmi_om_fan_get_set` for fan input. The get branch uses method ID 17, instance zero, and a two-DWORD buffer with the RPM feature identifier in the first DWORD. `lwmi_om_fan_info_collect_cd00` and `lwmi_om_master_bind` govern channel support. The v6.17 file at the same path, blob `2a960b278f11744761fa7ff5dca932f13fcd75b0`, has the same Other Mode GUID but lacks the reviewed fan-input implementation.
- Linux `drivers/platform/x86/lenovo/wmi-capdata.h`, blob `92098aeeee84a09cb8d8724d54b9914132476e0b`, defines the feature-key packing. `wmi-capdata.c` blob `cdcddf4053391344efde07e109bab00b4d7d6593` supplies the three capability GUIDs. `wmi-helpers.h` blob `039fe61003ceb9196835b64fce519f91b349c62a` fixes the two-DWORD layout and mode value.
- Linux `drivers/platform/wmi/core.c`, blob `a99da9b7039d787ce3c1e0ece74ffbd79fafd3f7`. `wmidev_evaluate_method` maps the method descriptor to the platform's `WMxx` name and passes instance, method ID and buffer. `wmidev_invoke_method` cannot deliver a requested nonempty result if AML returns no object. `drivers/platform/x86/lenovo/wmi-helpers.c` blob `687caa22626324cc79213ef598462bc14a4b583d` requests a result for an integer read.
- Linux `drivers/platform/x86/lenovo/wmi-gamezone.c`, blob `94a57b0160cb122402ad926c0c9f1706820483eb`, with [Linux 7.1 Gamezone documentation](https://docs.kernel.org/7.1/wmi/devices/lenovo-wmi-gamezone.html). Its thermal-mode/fan-mode implementation has a different method-ID contract from the present `WMAA` body.

## Original method verification

`scripts/verify_wmi_rpm.py` extracts the complete 239-byte original `WMAE` method at DSDT offset `0xde8b` by the AML package length. It keeps all method bytes unchanged and places the method in its original scope in a synthetic SSDT. A synthetic DSDT provides the referenced integer objects and mutex. The fixture has no operation regions. AcpiExec runs userspace AML with initialization methods disabled. All four driver-channel requests returned no object and preserved both synthetic integer values. A second run reproduced the report byte for byte. The channel numbers identify upstream request slots. Physical fan count and live method availability remain unknown.

The positive GUID match and negative AML result independently explain why that upstream RPM implementation does not apply to the examined DSDT. The result covers the PSCN24WW method and the pinned upstream driver behavior. An OEM Windows driver, runtime AML replacement, other WMI endpoints, eSPI/EC, and board-level integration require separate evidence. The kernel currently installed on the user's machine was not checked.

```fish
python3 scripts/verify_wmi_rpm.py ../work-inventory/inventory /path/to/iasl /path/to/acpiexec
```

The next distinction to resolve is whether the runtime installs matching table bytes. Continue with read-only runtime ACPI table hashes and firmware identity when the device is available. In the updater, continue looking for evidence of the EC image format and containment without executing any vendor helper. This stage adds no reconstructed complete function, FD coverage, or hardware access.

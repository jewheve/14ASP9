// Execute bounded original setup decisions against synthetic RAM.
//@category Verification

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Random;

public class Stage56DecisionAudit extends GhidraScript {
    private static final long BUFFER = 0x1000000;
    private static final long STACK = 0x1002000;
    private static final long RETURN = 0x1003000;
    private static final long NOT_FOUND = 0x800000000000000eL;
    private static final long INVALID_PARAMETER = 0x8000000000000002L;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("expected a single decision scope");
        }
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            int count = switch (args[0]) {
                case "bds" -> bds(emu);
                case "delay" -> delay(emu);
                case "raid" -> raid(emu);
                case "pbs" -> pbs(emu);
                case "audio" -> audio(emu);
                case "wwan" -> wwan(emu);
                case "camera" -> camera(emu);
                case "edp" -> edp(emu);
                case "lid" -> lid(emu);
                case "d3cold" -> d3cold(emu);
                case "pbs_agesa" -> pbsAgesa(emu);
                case "pbs_typec" -> pbsTypeC(emu);
                case "pmf_pei" -> pmfPei(emu);
                case "aod_shape" -> aodShape(emu);
                case "acpi_override_scope" -> acpiOverrideScope(emu);
                case "acpi_provider_scope" -> acpiProviderScope(emu);
                case "acpi_oem_header" -> acpiOemHeader(emu);
                case "acpi_override_header" -> acpiOverrideHeader(emu);
                case "camera_install" -> cameraInstall(emu);
                case "ip4_route" -> ip4Route(emu);
                case "ip6_route" -> ip6Route(emu);
                case "ip6_callback" -> ip6Callback(emu) + ip6GeneralConsumers(emu);
                case "http_route" -> httpRoute(emu);
                case "d3_provider" -> d3Provider(emu);
                case "d3_once" -> d3Once(emu);
                case "pmf_dxe_projection" -> pmfDxeProjection(emu);
                case "pxe_uri_gate" -> pxeUriGate(emu);
                case "dialog_callback" -> dialogCallback(emu);
                case "uma_sync" -> umaSync(emu);
                case "aod_smm_storage" -> aodSmmStorage(emu);
                case "aod_dxe_routes" -> aodDxeRoutes(emu);
                case "system_config_mirror" -> systemConfigMirror(emu);
                case "front_bds_checkpoint" -> frontBdsCheckpoint(emu);
                case "front_enrollment" -> frontEnrollment(emu);
                case "cbs_usb4_projection" -> cbsUsb4Projection(emu);
                case "usb4_pei_gate" -> usb4Consumer(emu, true);
                case "usb4_dxe_gate" -> usb4Consumer(emu, false);
                case "cloud_selected_option" -> cloudSelectedOption(emu);
                case "cloud_confirm" -> cloudConfirm(emu);
                case "ip6_restore" -> ip6Restore(emu);
                case "cloud_bds" -> cloudProducer(emu, new CloudProducer(
                    0x233f4, 0x23434, 0x23439, 0x23453, 0x23458, 0x23463, 0x23610, 0x35c18, 0x32760))
                    + cloudFileNode(emu);
                case "cloud_manager" -> cloudProducer(emu, new CloudProducer(
                    0xe40c, 0xe44c, 0xe451, 0xe46b, 0xe470, 0xe47b, 0xe628, 0x1ed28, 0x1cb20));
                case "cloud_maint" -> cloudProducer(emu, new CloudProducer(
                    0x1695c, 0x1699c, 0x169a1, 0x169bb, 0x169c0, 0x169cb, 0x16b78, 0x77368, 0x73590));
                default -> throw new IllegalArgumentException("unknown scope");
            };
            println("STAGE56_DECISIONS " + args[0] + " " + count);
        }
        finally {
            emu.dispose();
        }
    }

    private int bds(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int pcd : new int[] {0, 1, 255}) {
            for (int mode : new int[] {0, 1, 2, 255}) {
                for (int force : new int[] {0, 1, 2, 255}) {
                    emu.writeRegister("RAX", pcd);
                    emu.writeRegister("RBP", BUFFER);
                    emu.writeMemory(absolute(BUFFER + 0x69), new byte[] {(byte) mode});
                    emu.writeMemory(absolute(BUFFER + 0x142), new byte[] {(byte) force});
                    long end = stepTo(emu, 0x2b230, rva(0x2b243), rva(0x2b271));
                    require(end == rva(pcd != 0 || (mode == 1 && force == 1) ? 0x2b243 : 0x2b271),
                            "BDS RAID marker gate");
                    checked++;
                }
            }
        }
        long[] targets = {0x2c698, 0x2c693, 0x2c685, 0x2c654};
        for (int selector : new int[] {0, 1, 2, 3, 4, 255, 65535, 65537}) {
            emu.writeRegister("RBX", selector);
            emu.writeRegister("R14", 1);
            int low = selector & 0xffff;
            long end = stepTo(emu, 0x2c642, rva(targets[0]), rva(targets[1]),
                              rva(targets[2]), rva(targets[3]));
            require(end == rva(low < targets.length ? targets[low] : targets[0]), "BDS UI selector");
            checked++;
        }
        return checked;
    }

    private int delay(EmulatorHelper emu) throws Exception {
        int checked = 0;
        put64(emu, rva(0x3ce0), BUFFER);
        for (long protocol : new long[] {0, 1, NOT_FOUND}) {
            for (long read : new long[] {0, 1, NOT_FOUND}) {
                for (int value : new int[] {0, 1, 2, 255}) {
                    emu.writeRegister("RSP", STACK);
                    put64(emu, STACK + 0x138, RETURN);
                    emu.writeMemory(absolute(STACK + 0x122), new byte[] {(byte) value});
                    putByte(emu, STACK + 0xe2, value == 1 ? 0 : 1);
                    emu.writeMemory(absolute(BUFFER + 0x29), new byte[] {0});
                    emu.writeRegister("RAX", protocol);
                    long end = stepTo(emu, 0x962, rva(0x97b), RETURN);
                    if (protocol != 0) {
                        require(end == rva(0x97b), "Delay RAID falls back to Setup read");
                        emu.writeRegister("RAX", read);
                        stepTo(emu, 0x980, RETURN);
                    }
                    else {
                        require(end == RETURN, "Delay RAID marker shortcut");
                    }
                    int expected = protocol == 0 || (read == 0 && value == 1) ? 1 : 0;
                    require((emu.readRegister("RAX").intValue() & 0xff) == expected, "Delay result");
                    require(emu.readMemory(absolute(BUFFER + 0x29), 1)[0] == expected, "Delay state");
                    checked++;
                }
            }
        }
        return checked;
    }

    private int raid(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int mask = 0; mask < 8; mask++) {
            long input = (mask & 1) != 0 ? BUFFER : 0;
            long firstOut = (mask & 2) != 0 ? BUFFER + 0x20 : 0;
            long secondOut = (mask & 4) != 0 ? BUFFER + 0x28 : 0;
            for (long entry : new long[] {0x30a3c, 0x30a60}) {
                put64(emu, BUFFER + 0x20, 17);
                put64(emu, BUFFER + 0x28, 19);
                put64(emu, STACK, RETURN);
                emu.writeRegister("RDX", input);
                emu.writeRegister("R8", firstOut);
                emu.writeRegister("R9", secondOut);
                emu.writeRegister("RSP", STACK);
                stepTo(emu, entry, RETURN);
                boolean valid = firstOut != 0 && (entry == 0x30a3c ? secondOut != 0 : input != 0);
                require(emu.readRegister("RAX").longValue() == (valid ? NOT_FOUND : INVALID_PARAMETER),
                        "RAIDXpert2 Config Access status");
                require(get64(emu, BUFFER + 0x20) == (valid ? input : 17), "RAID Progress pointer");
                require(get64(emu, BUFFER + 0x28) == 19, "RAID Results untouched");
                checked++;
            }
        }
        for (int action : new int[] {0, 1, 2}) {
            for (int level : new int[] {0, 1, 2, 3, 4, 5, 8, 11, 13, 255}) {
                put64(emu, BUFFER, level);
                put64(emu, BUFFER + 0x28, 19);
                put64(emu, STACK, RETURN);
                put64(emu, STACK + 0x28, BUFFER);
                put64(emu, STACK + 0x30, BUFFER + 0x28);
                emu.writeRegister("RDX", action);
                emu.writeRegister("R8", 0x3416);
                emu.writeRegister("RSP", STACK);
                stepTo(emu, 0x30a84, RETURN);
                long expected = action == 2 ? 0x8000000000000003L : 0;
                require(emu.readRegister("RAX").longValue() == expected, "RAID Level Callback status");
                require(get64(emu, BUFFER) == level && get64(emu, BUFFER + 0x28) == 19,
                        "RAID Level Callback leaves value and action request untouched");
                checked++;
            }
        }
        return checked;
    }

    private int pbs(EmulatorHelper emu) throws Exception {
        long tooSmall = 0x8000000000000005L;
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND, tooSmall}) {
            for (int size : new int[] {0, 0x17f, 0x180, 0x181}) {
                emu.writeRegister("RAX", status);
                emu.writeRegister("RSP", STACK);
                put64(emu, STACK + 0x40, size);
                long end = stepTo(emu, 0x2fe44, rva(0x2fe60), rva(0x2fecb));
                require(end == rva(status == tooSmall && size == 0x180 ? 0x2fe60 : 0x2fecb),
                        "PBS probe result and size");
                checked++;
            }
        }
        for (int value : new int[] {0, 1, 9, 10, 254, 255}) {
            for (long status : new long[] {0, 1, NOT_FOUND}) {
                emu.writeMemory(absolute(BUFFER + 0x86), new byte[] {(byte) value});
                emu.writeRegister("RBX", BUFFER);
                emu.writeRegister("RDI", BUFFER + 0x200);
                emu.writeRegister("R14", 0x180);
                emu.writeRegister("RAX", status);
                long end = stepTo(emu, 0x2fea1, rva(0x2feb7), rva(0x2febc));
                require(end == rva(status == 0 ? 0x2feb7 : 0x2febc), "PBS second read status");
                if (status == 0) {
                    require(emu.readRegister("R8").longValue() == 0x180, "PBS copied byte count");
                }
                require(Byte.toUnsignedInt(emu.readMemory(absolute(BUFFER + 0x86), 1)[0]) == value,
                        "PBS read-success path does not normalize the working copy");
                checked++;

                emu.writeRegister("RAX", status);
                emu.writeMemory(absolute(BUFFER + 0x33), new byte[] {0x7f});
                stepTo(emu, 0x2fed3, rva(0x2feef));
                int expected = status < 0 || value != 255 ? value : 0;
                require(Byte.toUnsignedInt(emu.readMemory(absolute(BUFFER + 0x86), 1)[0]) == expected,
                        "PBS fallback sentinel check");
                require(emu.readMemory(absolute(BUFFER + 0x33), 1)[0] == (status < 0 ? 0x7f : 1),
                        "PBS fallback sensor setting");
                checked++;
            }
        }
        emu.writeMemory(absolute(BUFFER), new byte[0x180]);
        emu.writeRegister("RDI", BUFFER);
        emu.writeRegister("RSI", 0x180);
        // Start after the two model-specific PCD responses. The checked defaults do not use them.
        stepTo(emu, 0x2ff51, rva(0x30186));
        byte[] defaults = emu.readMemory(absolute(BUFFER), 0x180);
        require(defaults[0x04] == 4 && defaults[0x05] == 1 && defaults[0x33] == 1
                && defaults[0x45] == 0 && defaults[0x84] == 0 && defaults[0x85] == 1
                && defaults[0x86] == 0, "PBS fallback defaults");
        return checked + 1;
    }

    private int audio(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int value : new int[] {0, 1, 2, 254, 255}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RAX", status);
                put64(emu, STACK + 0x1d8, BUFFER);
                put64(emu, STACK + 0x1d0, -1);
                putByte(emu, STACK + 0x73, value);
                long end = stepTo(emu, 0x3e4, rva(0x405), rva(0x448));
                require(end == rva(status < 0 ? 0x448 : 0x405), "audio context read status");
                require((int) get64(emu, STACK + 0x1d0) == (status < 0 ? -1 : value),
                        "audio context dword value");
                checked++;

                emu.writeRegister("RAX", status);
                put64(emu, STACK + 0x1d0, BUFFER);
                putByte(emu, STACK + 0x116, value);
                end = stepTo(emu, 0x48c, rva(0x4b9), rva(0x4bf), rva(0x4c6));
                require(end == rva(status < 0 ? 0x4c6 : value == 0 ? 0x4bf : 0x4b9),
                        "USB sideband audio predicate");
                checked++;

                emu.writeRegister("RAX", status);
                emu.writeRegister("RBX", BUFFER);
                putByte(emu, BUFFER + 0x33, 0x7f);
                putByte(emu, BUFFER + 0x86, value);
                stepTo(emu, 0x5b7, rva(0x5d3));
                require(readByte(emu, BUFFER + 0x33) == (status < 0 ? 0x7f : 1),
                        "audio fallback sensor policy");
                require(readByte(emu, BUFFER + 0x86) == (status >= 0 && value == 255 ? 0 : value),
                        "audio fallback sentinel");
                checked++;
            }
        }
        byte[] defaults = new byte[0x180];
        java.util.Arrays.fill(defaults, (byte) 0x7f);
        emu.writeMemory(absolute(BUFFER), defaults);
        emu.writeRegister("RDI", BUFFER);
        emu.writeRegister("RAX", 0x1234);
        emu.writeRegister("RBX", 0x5678);
        stepTo(emu, 0x635, rva(0x86a));
        require(readByte(emu, BUFFER + 0x33) == 1 && readByte(emu, BUFFER + 0x86) == 0
                && readByte(emu, BUFFER + 0x43) == 1 && readByte(emu, BUFFER + 0xe6) == 0,
                "audio original initializer values");
        return checked + 1;
    }

    private int wwan(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int value : new int[] {0, 1, 2, 3, 127, 128, 255}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RAX", 0x12345678);
            put64(emu, STACK + 0x1d8, BUFFER);
            putByte(emu, STACK + 0xd5, value);
            long end = stepTo(emu, 0x718, rva(0x752), rva(0x758));
            require(end == rva(value <= 2 ? 0x752 : 0x758), "WWAN unsigned threshold");
            require((int) get64(emu, STACK + 0x1d0) == 0x12345678, "WWAN preserves query result");
            if (value <= 2) {
                require(get64(emu, STACK + 0x20) == STACK + 0x1d0, "WWAN context pointer");
            }
            checked++;
        }
        return checked;
    }

    private int camera(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int support : new int[] {0, 1, 255}) {
                for (int device : new int[] {0, 1, 0x100, 0xffff}) {
                    emu.writeRegister("RSP", STACK);
                    emu.writeRegister("RAX", status);
                    emu.writeMemory(absolute(STACK + 0x11a),
                                    new byte[] {(byte) support, (byte) device, (byte) (device >> 8)});
                    long end = stepTo(emu, 0x6ee, rva(0x712), rva(0x768), rva(0x7ac));
                    require(end == rva(status < 0 ? 0x7ac : support != 0 && device != 0 ? 0x712 : 0x768),
                            "camera byte/word gate");
                    checked++;
                }
            }
        }
        for (int value : new int[] {0, 1, 2, 11, 12, 255}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("R9", 0);
            putByte(emu, STACK + 0x103, value);
            long end = stepTo(emu, 0x768, rva(0x7ac), rva(0x7a3));
            require(end == rva(value == 0 ? 0x7ac : 0x7a3), "camera module event predicate");
            if (value != 0) {
                require(emu.readRegister("R8").longValue() == rva(0x7b8), "camera module event callback");
            }
            checked++;
        }
        for (int value : new int[] {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 128, 255}) {
            emu.writeRegister("RBP", BUFFER);
            putByte(emu, BUFFER + 0x23, value);
            stepTo(emu, 0x80a, rva(0x8a0));
            long expected = 0;
            if (value >= 1 && value <= 11) {
                ByteBuffer bytes = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
                bytes.put(("CAM" + value).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                expected = bytes.getLong(0);
            }
            require(emu.readRegister("RBX").longValue() == expected, "camera selector result");
            checked++;
        }
        return checked;
    }

    private int edp(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int count : new int[] {0, 1, 2, 3, 4}) {
            for (int value : new int[] {0, 1, 2, 255}) {
                emu.writeRegister("RSP", STACK);
                put64(emu, STACK + 0x48, count);
                putByte(emu, STACK + 0x1be, value);
                emu.writeMemory(absolute(STACK + 0x58),
                                new byte[] {11,0,0,0, 22,0,0,0, 33,0,0,0, 44,0,0,0});
                stepTo(emu, 0xa07, rva(0xa56));
                boolean swap = count > 1 && value == 1;
                for (int i = 0; i < 4; i++) {
                    int expected = 11 * (swap && i == 0 ? count : swap && i == count - 1 ? 1 : i + 1);
                    require(readByte(emu, STACK + 0x58 + 4 * i) == expected, "GOP candidate order");
                }
                checked++;
            }
        }
        return checked;
    }

    private int lid(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int value : new int[] {0, 1, 2, 255}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RBP", BUFFER);
                emu.writeRegister("RBX", status);
                putByte(emu, BUFFER + 0xf, value);
                long end = stepTo(emu, 0x417, rva(0x441), rva(0x46a));
                boolean send = status >= 0 && value != 0;
                require(end == rva(send ? 0x441 : 0x46a), "Dynamic Lid predicate");
                if (send) {
                    require(emu.readRegister("R8").longValue() == rva(0x5c0),
                            "Dynamic Lid callback pointer");
                }
                checked++;
            }
        }
        return checked;
    }

    private int d3cold(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int value : new int[] {0, 1, 2, 127, 128, 255}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RBP", BUFFER);
                emu.writeRegister("RAX", status);
                put64(emu, STACK + 0x30, -1);
                put64(emu, BUFFER + 0x130, BUFFER + 0x300);
                putByte(emu, BUFFER + 0x48, value);
                long end = stepTo(emu, 0x10e9, rva(0x110f), rva(0x1311));
                require(end == rva(status < 0 ? 0x1311 : 0x110f), "D3 Cold read status");
                require(get64(emu, STACK + 0x30) == (status < 0 ? -1 : (long) value << 32),
                        "D3 Cold context dword projection");
                checked++;
            }
        }
        int[] tags = {0x34584c53, 0x3344564e, 0x33444f4c, 0x33444453, 0x55555555};
        int[] offsets = {4, 0x50, 0x54, 0x58};
        for (int i = 0; i < tags.length; i++) {
            for (int value : new int[] {0, 1, 2, 128, 255}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RBP", STACK + 0x100);
                put64(emu, STACK + 0x230, BUFFER + 0x200);
                putByte(emu, STACK + 0x10e, value);
                putByte(emu, STACK + 0x185, value ^ 0x5a);
                putByte(emu, STACK + 0x186, value ^ 0xa5);
                stepTo(emu, 0x12c4, rva(0x1304));
                require((int) get64(emu, STACK + 0x80) == value, "NVMe D3 Cold context");
                require((int) get64(emu, STACK + 0x84) == (value ^ 0x5a), "LOM D3 Cold context");
                require((int) get64(emu, STACK + 0x88) == (value ^ 0xa5), "SD D3 Cold context");
                require(get64(emu, STACK + 0x20) == STACK + 0x30, "D3 Cold callback context pointer");
                require(emu.readRegister("R9").longValue() == rva(0x131c), "D3 Cold callback entry");
                checked++;
                for (int kind : new int[] {7, 8}) {
                    emu.writeRegister("RSP", STACK);
                    put64(emu, STACK, RETURN);
                    put64(emu, BUFFER + 0x100, tags[i]);
                    putByte(emu, BUFFER + 0xff, kind);
                    putByte(emu, BUFFER + 0x105, 0x37);
                    for (int offset : offsets) {
                        emu.writeMemory(absolute(BUFFER + offset), new byte[] {0, 0, 0, 0});
                    }
                    if (i < offsets.length) {
                        putByte(emu, BUFFER + offsets[i], value);
                    }
                    emu.writeRegister("RDX", BUFFER + 0x100);
                    emu.writeRegister("R8", BUFFER);
                    stepTo(emu, 0x131c, RETURN);
                    int expected = i < offsets.length && kind == 8 && value != 0 ? value : 0x37;
                    require(readByte(emu, BUFFER + 0x105) == expected, "D3 Cold callback tag result");
                    checked++;
                }
            }
        }
        return checked;
    }

    private void putByte(EmulatorHelper emu, long address, int value) {
        emu.writeMemory(absolute(address), new byte[] {(byte) value});
    }

    private int pbsAgesa(EmulatorHelper emu) throws Exception {
        int checked = 0;
        byte[] stored = new byte[384];
        byte[] defaults = new byte[384];
        java.util.Arrays.fill(stored, (byte) 0xa5);
        java.util.Arrays.fill(defaults, (byte) 0x5a);
        for (int status : new int[] {0, 1, 0x8000000e}) {
            for (int marker : new int[] {0, 1, 46, 47, 48, 49, 69, 132, 247, 248, 249, 384, 65535}) {
                emu.writeRegister("ESP", STACK);
                emu.writeRegister("ESI", BUFFER);
                emu.writeRegister("EDI", 0);
                emu.writeRegister("EBX", status);
                put32(emu, STACK + 0x10, 384);
                stored[0x2f] = (byte) marker;
                stored[0x30] = (byte) (marker >> 8);
                emu.writeMemory(absolute(STACK + 0x18), stored);
                emu.writeMemory(absolute(BUFFER), defaults);
                long branch = stepTo(emu, 0x95e, rva(0x97b), rva(0x9a7), rva(0x9b8));
                if (status < 0) {
                    require(branch == rva(0x9a7), "negative PBS read initializes temporary buffer");
                    emu.writeMemory(absolute(STACK + 0x18), defaults);
                    emu.writeRegister("EAX", 0);
                    stepTo(emu, 0x9ac, rva(0x9b8));
                }
                else if (marker < 248) {
                    require(branch == rva(0x97b), "old PBS marker invokes working defaults");
                    emu.writeRegister("EAX", 0);
                    stepTo(emu, 0x980, rva(0x9b8));
                }
                else {
                    require(branch == rva(0x9b8), "current/larger marker bypasses migration");
                }
                byte[] expected = status < 0 ? defaults.clone() : stored.clone();
                if (status >= 0 && marker < 248) {
                    System.arraycopy(defaults, marker, expected, marker, 248 - marker);
                    expected[0x2f] = (byte) 248;
                    expected[0x30] = 0;
                }
                require(java.util.Arrays.equals(expected, emu.readMemory(absolute(STACK + 0x18), 384)),
                        "PBS migration touches precisely the observed range and marker");
                require(emu.readRegister("ECX").longValue() == BUFFER
                        && emu.readRegister("EDX").longValue() == STACK + 0x18
                        && read32(emu, STACK - 4) == 384, "final copy arguments");
                checked++;
            }
        }
        return checked;
    }

    private int pbsTypeC(EmulatorHelper emu) throws Exception {
        int checked = 0;
        long[] lookup = {0x5df7, 0x5e00, 0x5e1a, 0x5e2c, 0x5e3e};
        long[] calls = {0x5e14, 0x5e26, 0x5e38, 0x5e4a};
        int[] tokens = {0xfc040, 0xfc050, 0xfc041, 0xfc051};
        for (int status : new int[] {0, 1, 0x8000000e}) {
            for (int value = 0; value < 256; value++) {
                emu.writeRegister("ESP", STACK);
                emu.writeRegister("EAX", status);
                emu.writeRegister("EDI", 0x1234);
                putByte(emu, STACK + 0xc3, value);
                long end = stepTo(emu, 0x5de2, rva(lookup[0]), rva(lookup[1]), rva(0x5e50), rva(0x5e52));
                long expected = status < 0 ? 0x5e52 : value == 0 ? lookup[1] : value <= 2 ? lookup[0] : 0x5e50;
                require(end == rva(expected), "FCH Type-C value class");
                if (status >= 0 && value <= 2) {
                    long start = value == 0 ? 0x5e05 : 0x5dfc;
                    for (int i = 0; i < calls.length; i++) {
                        stepTo(emu, start, rva(calls[i]));
                        long sp = emu.readRegister("ESP").longValue();
                        require(read32(emu, sp) == (int) rva(0x8690) && read32(emu, sp + 4) == tokens[i]
                                && read32(emu, sp + 8) == (value == 0 ? 1 : 0), "FCH Type-C PCD tuple");
                        // Skip services after observing original call arguments.
                        start = calls[i] + 3;
                        if (i + 1 < calls.length) {
                            stepTo(emu, start, rva(lookup[i + 2]));
                            start = lookup[i + 2] + 5;
                        }
                    }
                }
                checked++;
            }
        }
        return checked;
    }

    private int pmfPei(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int status : new int[] {0, 1, 0x8000000e}) {
            for (int value = 0; value < 256; value++) {
                emu.writeRegister("ESP", STACK);
                emu.writeRegister("EBP", BUFFER);
                emu.writeRegister("EAX", status);
                putByte(emu, BUFFER - 0x174, value);
                long end = stepTo(emu, 0x2a9, rva(0x2be), rva(0x2c6));
                require(end == rva(status == 0 && value == 0 ? 0x2c6 : 0x2be), "PMF PEI table-add gate");
                checked++;
            }
        }
        return checked;
    }

    private int aodShape(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int status : new int[] {0, 1, 0x8000000e}) {
            for (int size : new int[] {0, 43, 44, 45, 799, 800, 801, 65535, 65536}) {
                for (int header : new int[] {0, 43, 44, 45, 799, 800, 801, 65535}) {
                    emu.writeRegister("ECX", status);
                    emu.writeRegister("ESP", STACK);
                    emu.writeRegister("ESI", BUFFER);
                    emu.writeRegister("EDI", BUFFER + 16);
                    emu.writeRegister("EBX", 0);
                    put32(emu, STACK + 0x10, size);
                    put32(emu, BUFFER, header);
                    stepTo(emu, 0x4fb, rva(0x523));
                    boolean accepted = status >= 0 && size >= 44 && size == header;
                    require(read32(emu, BUFFER + 16) == (accepted ? BUFFER : 0), "AOD output pointer");
                    require(emu.readRegister("EAX").intValue() == (accepted ? status : 0x8000000e),
                            "AOD shape status");
                    checked++;
                }
            }
        }
        return checked;
    }

    private int cameraInstall(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int selector = 0; selector < 256; selector++) {
            emu.writeRegister("RBP", BUFFER);
            putByte(emu, BUFFER + 0x23, selector);
            stepTo(emu, 0x80a, rva(0x8a0));
            long tag = emu.readRegister("RBX").longValue();
            for (int selected : new int[] {1, 5, 10, 11}) {
                long header = 0x4d4143 | ((long) ('0' + (selected > 9 ? 1 : selected)) << 24);
                if (selected > 9) {
                    header |= (long) ('0' + selected % 10) << 32;
                }
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RDI", 11);
                put64(emu, BUFFER + 0x110, BUFFER + 0x200);
                put64(emu, BUFFER + 0x210, header);
                put64(emu, STACK + 0x38, 0x612);
                put64(emu, STACK + 0x48, BUFFER + 0x400);
                long end = stepTo(emu, 0x994, rva(0x9c8), rva(0x9e0));
                require(end == rva(selector == selected ? 0x9c8 : 0x9e0), "camera selector and OEM table ID");
                if (selector == selected) {
                    require(emu.readRegister("RCX").longValue() == BUFFER + 0x400
                            && emu.readRegister("RDX").longValue() == BUFFER + 0x200
                            && emu.readRegister("R8").longValue() == 0x612
                            && emu.readRegister("R9").longValue() == STACK + 0x40,
                            "camera InstallAcpiTable arguments");
                }
                require(emu.readRegister("RBX").longValue() == tag, "camera table selector preserved");
                checked++;
            }
        }
        for (long index : new long[] {0, 10, 11}) {
            emu.writeRegister("RDI", index);
            long end = stepTo(emu, 0x9a1, rva(0x8aa), rva(0x9e0));
            require(end == rva(index < 11 ? 0x8aa : 0x9e0), "camera RAW section iteration bound");
            checked++;
        }
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            emu.writeRegister("RAX", status);
            long end = stepTo(emu, 0x9ca, rva(0x9dd), rva(0x9e0));
            require(end == rva(status < 0 ? 0x9e0 : 0x9dd), "camera successful-install free branch");
            checked++;
        }
        return checked;
    }

    private int ip4Route(EmulatorHelper emu) throws Exception {
        int checked = 0;
        long bufferTooSmall = 0x8000000000000005L;
        for (long status : new long[] {0, 1, bufferTooSmall, NOT_FOUND, INVALID_PARAMETER}) {
            emu.writeRegister("RAX", status);
            emu.writeRegister("RSP", STACK);
            long end = stepTo(emu, 0xa1b2, rva(0xa1c1), rva(0xa21c));
            require(end == rva(status == bufferTooSmall ? 0xa1c1 : 0xa21c), "IPv4 first ConfigToBlock gate");
            emu.writeRegister("RAX", status);
            emu.writeRegister("RBX", BUFFER);
            emu.writeRegister("RBP", BUFFER + 0x400);
            end = stepTo(emu, 0xa1de, rva(0xa1ec), rva(0xa1f4));
            require(end == rva(status < 0 ? 0xa1f4 : 0xa1ec), "IPv4 second ConfigToBlock gate");
            checked += 2;
        }
        for (int value = 0; value < 256; value++) {
            emu.writeRegister("RDI", BUFFER);
            emu.writeRegister("RBX", BUFFER + 0x400);
            emu.writeRegister("RSI", BUFFER + 0x500);
            putByte(emu, BUFFER + 1, value);
            long end = stepTo(emu, 0x9a38, rva(0x9a53), rva(0x9a66));
            require(end == rva(value == 1 ? 0x9a53 : 0x9a66), "IPv4 DHCP exact-one predicate");
            if (value == 1) {
                require(read32(emu, BUFFER + 0x400) == 1 && emu.readRegister("RDX").longValue() == 1
                        && emu.readRegister("R8").longValue() == 4, "IPv4 DHCP SetData arguments");
            }
            checked++;
        }
        return checked;
    }

    private int ip6Route(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int match : new int[] {0, 1}) {
            for (String request : new String[] {"", "A", "X=Y", "VALUE=00&WIDTH=01"}) {
                emu.writeRegister("RAX", match);
                emu.writeRegister("RBX", BUFFER);
                emu.writeRegister("RSI", 0);
                emu.writeRegister("RDI", BUFFER + 0x200);
                emu.writeMemory(absolute(BUFFER), (request + '\0').getBytes(java.nio.charset.StandardCharsets.UTF_16LE));
                stepTo(emu, 0xee1a, rva(0xee59));
                require(emu.readRegister("RAX").longValue() == (match != 0 ? 0 : NOT_FOUND), "IPv6 RouteConfig result");
                require(get64(emu, BUFFER + 0x200) == BUFFER + (match != 0 ? request.length() * 2L : 0),
                        "IPv6 RouteConfig progress pointer");
                checked++;
            }
        }
        return checked;
    }

    private int ip6Callback(EmulatorHelper emu) throws Exception {
        int checked = 0;
        long actionRequest = BUFFER + 0x900;
        long[][] entryCases = {
            {0, 3, 0, 0, INVALID_PARAMETER},
            {1, 0, 0, 1, INVALID_PARAMETER},
            {1, 1, 1, 0, INVALID_PARAMETER},
            {1, 2, 1, 1, 0x8000000000000003L},
            {1, 3, 0, 0, 0}, {1, 4, 0, 0, 0},
            {1, 5, 1, 1, 0x8000000000000003L},
        };
        for (long[] item : entryCases) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RCX", item[0] == 0 ? 0 : BUFFER + 0x3e8);
            emu.writeRegister("RDX", item[1]);
            put64(emu, STACK + 0x28, item[2] == 0 ? 0 : BUFFER + 0x800);
            put64(emu, STACK + 0x30, item[3] == 0 ? 0 : actionRequest);
            put64(emu, STACK, RETURN);
            stepTo(emu, 0xf3fc, RETURN);
            require(emu.readRegister("RAX").longValue() == item[4], "IPv6 callback entry status");
            checked++;
        }
        int[] questions = {0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107, 0x11b, 0x11f};
        int[] handlers = {0xf6be, 0xf67e, 0xf64f, 0xf620, 0xf588, 0xf55b, 0xf4fe, 0xf53e, 0xf53e};
        long[] stops = Arrays.stream(handlers).mapToLong(this::rva).toArray();
        for (int i = 0; i < questions.length; i++) {
            emu.writeRegister("RBP", 1);
            emu.writeRegister("R14", questions[i]);
            require(stepTo(emu, 0xf4a0, stops) == rva(handlers[i]), "IPv6 browser action dispatch");
            checked++;
        }
        long browser = BUFFER + 0x1000;
        int[] calls = {0xf5cf, 0xf5ea, 0xf606};
        int[] type = {2, 3, 1};
        int[] offsets = {0x410, 0x414, 0x418};
        long[] cases = {0, 1, 2, 0xffffffffL};
        for (long policy : cases) {
            for (int failing = -1; failing < calls.length; failing++) {
                emu.writeRegister("R13", 0);
                emu.writeRegister("R15", actionRequest);
                emu.writeRegister("RSI", browser);
                emu.writeRegister("RDI", BUFFER);
                put32(emu, browser + 4, (int) policy);
                put32(emu, browser + 8, failing == 1 ? 0 : -1);
                put32(emu, BUFFER + 0x410, 7);
                put64(emu, BUFFER + 0x418, 0x0123456789abcdefL);
                put64(emu, actionRequest, 0x91);
                stepTo(emu, 0xf588, rva(calls[0]));
                int translated = policy == 0 ? 1 : policy == 1 ? 0 : 7;
                require(read32(emu, BUFFER + 0x410) == translated, "IPv6 policy transformation");
                require(read32(emu, BUFFER + 0x414) == (failing == 1 ? 0 : -1), "IPv6 DAD copy");
                for (int i = 0; i < calls.length; i++) {
                    require(emu.readRegister("RCX").longValue() == BUFFER + 0x370
                            && emu.readRegister("RDX").longValue() == type[i]
                            && emu.readRegister("R8").longValue() == (i == 2 ? 8 : 4)
                            && emu.readRegister("R9").longValue() == BUFFER + offsets[i],
                            "IPv6 SetData arguments");
                    emu.writeRegister("RAX", i == failing ? NOT_FOUND : i == 1 ? 1 : 0);
                    int next = i == 2 ? 0xf61b : calls[i + 1];
                    long end = stepTo(emu, calls[i] + 2, rva(0xf546), rva(next));
                    require(end == rva(i == failing ? 0xf546 : next), "IPv6 consumer status gate");
                    if (i == failing) {
                        require(get64(emu, actionRequest) == 0x91, "IPv6 error leaves ActionRequest");
                        break;
                    }
                    if (i == 2) {
                        require(get64(emu, actionRequest) == 2, "IPv6 requests submit");
                    }
                }
                checked++;
            }
        }
        return checked;
    }

    private int ip6GeneralConsumers(EmulatorHelper emu) throws Exception {
        int checked = 0;
        long value = BUFFER + 0x800;
        long data = BUFFER + 0x900;
        long badSize = 0x8000000000000004L;
        long unchanged = 0x8000000000000015L;
        for (int width : new int[] {3, 4}) {
            for (int requested : new int[] {0, 1, -1}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RCX", BUFFER);
                emu.writeRegister("RDX", width);
                emu.writeRegister("R8", value);
                put64(emu, STACK, RETURN);
                put64(emu, BUFFER + 0x208, data);
                put32(emu, value, requested);
                put32(emu, data, 1);
                stepTo(emu, 0x7cbc, RETURN);
                require(emu.readRegister("RAX").longValue() == (width != 4 ? badSize : requested == 1 ? unchanged : 0)
                        && read32(emu, data) == (width != 4 ? 1 : requested), "IPv6 DAD native acceptance");
                checked++;
            }
        }
        int[][] policyCases = {{3, 0, 1}, {4, 2, 1}, {4, 1, 1}, {4, 0, 1}, {4, 1, 0}};
        for (int i = 0; i < policyCases.length; i++) {
            int[] item = policyCases[i];
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RCX", BUFFER);
            emu.writeRegister("RDX", item[0]);
            emu.writeRegister("R8", value);
            put64(emu, STACK, RETURN);
            put32(emu, value, item[1]);
            put32(emu, BUFFER + 0xb0, item[2]);
            long end = stepTo(emu, 0x7b6c, rva(0x7bc2), RETURN);
            if (i < 3) {
                long status = i == 0 ? badSize : i == 1 ? INVALID_PARAMETER : unchanged;
                require(end == RETURN && emu.readRegister("RAX").longValue() == status, "IPv6 policy refusal");
            }
            else {
                require(end == rva(0x7bc2), "IPv6 different supported policy reaches state transition");
            }
            checked++;
        }
        return checked;
    }

    private int httpRoute(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int hasUri : new int[] {0, 1}) {
                for (int protocol = 0; protocol < 256; protocol++) {
                    emu.writeRegister("RAX", status);
                    emu.writeRegister("RBP", BUFFER + 0x600);
                    emu.writeRegister("RBX", BUFFER);
                    emu.writeRegister("R14", BUFFER + 0x40);
                    emu.writeRegister("R15", 0);
                    putByte(emu, BUFFER + 0x40, protocol);
                    put32(emu, BUFFER + 0x10a, hasUri == 0 ? 0 : 'h');
                    long end = stepTo(emu, 0x3853, rva(0x388b), rva(0x389b), rva(0x38b5));
                    require(end == rva(status < 0 ? 0x38b5 : hasUri == 0 ? 0x389b : 0x388b),
                            "HTTP route conversion and nonempty URI gate");
                    if (status >= 0 && hasUri != 0) {
                        require((emu.readRegister("RDX").intValue() & 255) == (protocol == 1 ? 1 : 0)
                                && emu.readRegister("R8").longValue() == BUFFER + 0x42
                                && emu.readRegister("R9").longValue() == BUFFER + 0x10a,
                                "HTTP route protocol, description and URI arguments");
                        emu.writeRegister("RAX", NOT_FOUND);
                        stepTo(emu, 0x3890, rva(0x3896));
                        stepTo(emu, 0x389b, rva(0x38b5));
                    }
                    else if (status >= 0) {
                        stepTo(emu, 0x389b, rva(0x38b5));
                    }
                    require(emu.readRegister("RAX").longValue() == (status < 0 ? status : 0),
                            "HTTP route return at local boundary");
                    checked++;
                }
            }
        }
        return checked;
    }

    private int d3Provider(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int mode : new int[] {0, 6, 7, 8, 255}) {
            emu.writeRegister("RAX", mode);
            long end = stepTo(emu, 0x1d29, rva(0x1d3c), rva(0x20ce));
            require(end == rva(mode == 7 ? 0x20ce : 0x1d3c), "CPM provider mode gate");
            checked++;
        }
        for (int signature : new int[] {0x54445353, 0x54445344}) {
            for (int filter : new int[] {0, 1, 2}) {
                emu.writeRegister("RCX", BUFFER);
                emu.writeRegister("RSI", filter == 0 ? 0 : BUFFER + 0x200);
                put32(emu, BUFFER, signature);
                put64(emu, BUFFER + 0x10, 0x50455055);
                put64(emu, BUFFER + 0x200, filter == 1 ? 0x50455055 : 0);
                long end = stepTo(emu, 0x1ec9, rva(0x1eeb), rva(0x1edf));
                require(end == rva(signature == 0x54445353 && filter != 2 ? 0x1eeb : 0x1edf),
                        "CPM raw table signature and optional OEM filter");
                checked++;
            }
        }
        for (int callback : new int[] {0, 1}) {
            for (int length : new int[] {0, 4, 11, 12, 13, 255}) {
                emu.writeRegister("RCX", BUFFER);
                emu.writeRegister("RBP", STACK);
                emu.writeRegister("R14", BUFFER + 0x800);
                emu.writeRegister("R15", callback == 0 ? 0 : BUFFER + 0x400);
                put64(emu, STACK - 0x41, BUFFER);
                put64(emu, STACK - 0x29, length);
                put64(emu, STACK + 0x7f, BUFFER + 0x600);
                long end = stepTo(emu, 0x1eeb, rva(0x1f14), rva(0x1f2f));
                require(end == rva(callback == 1 && length >= 12 ? 0x1f14 : 0x1f2f), "CPM callback start bound");
                if (end == rva(0x1f14)) {
                    require(emu.readRegister("RDX").longValue() == BUFFER + 8
                            && emu.readRegister("R8").longValue() == BUFFER + 0x600,
                            "CPM callback pointer and context");
                    for (int result : new int[] {0, 1}) {
                        emu.writeRegister("RBX", BUFFER + 8);
                        emu.writeRegister("RAX", result);
                        long next = stepTo(emu, 0x1f17, rva(0x1f14), rva(0x1f2f));
                        require(next == rva(result == 0 && length > 12 ? 0x1f14 : 0x1f2f),
                                "CPM callback iteration/early stop");
                        checked++;
                    }
                }
                checked++;
            }
        }
        return checked;
    }

    private int d3Once(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            emu.writeRegister("RAX", status);
            putByte(emu, rva(0x3da6), 0);
            stepTo(emu, 0x130a, rva(0x1311));
            require(readByte(emu, rva(0x3da6)) == 1, "D3 callback marks attempted dispatch regardless of result");
            require(stepTo(emu, 0x10ad, rva(0x130a), rva(0x10ba)) == rva(0x130a),
                    "D3 subsequent invocation skips protocol and table call");
            checked++;
        }
        return checked;
    }

    private int pmfDxeProjection(EmulatorHelper emu) throws Exception {
        long table = BUFFER + 0x800;
        int[] switches = {1, 10, 11, 12, 21, 28, 35, 36, 37, 327, 329};
        int[] masks = {0, 0x7ff, 0x555, 0x2aa};
        Random random = new Random(56);
        for (int mask : masks) {
            byte[] store = new byte[341];
            random.nextBytes(store);
            for (int bit = 0; bit < switches.length; bit++) {
                store[switches[bit]] = (byte) ((mask & (1 << bit)) == 0 ? 0 : mask == 0x7ff ? 1 : 255);
            }
            byte[] original = new byte[0x200];
            Arrays.fill(original, (byte) 0xa5);
            ByteBuffer before = ByteBuffer.wrap(original).order(ByteOrder.LITTLE_ENDIAN);
            before.putInt(0x14, 0x40000001);
            before.putInt(0x1ec, 0x40000001);
            ByteBuffer expected = ByteBuffer.wrap(original.clone()).order(ByteOrder.LITTLE_ENDIAN);
            ByteBuffer fields = ByteBuffer.wrap(store).order(ByteOrder.LITTLE_ENDIAN);
            expected.putInt(0x19, fields.getInt(6));
            if (store[1] != 0) expected.putInt(0x1d, fields.getInt(2));
            int[] inputs = {10, 11, 12, 21, 28, 35, 36};
            int[] bits = {3, 6, 8, 10, 11, 13, 15};
            for (int i = 0; i < bits.length; i++) {
                if (store[inputs[i]] != 0) {
                    expected.putInt(0x14, expected.getInt(0x14) | 1 << bits[i]);
                }
            }
            if (store[12] != 0) System.arraycopy(store, 13, expected.array(), 0x183, 8);
            if (store[21] != 0) System.arraycopy(store, 22, expected.array(), 0x18d, 6);
            if (store[28] != 0) System.arraycopy(store, 29, expected.array(), 0x195, 6);
            if (store[329] != 0) {
                expected.put(0x1b3, store[330]);
                for (int i = 0; i < 10; i++) {
                    expected.putInt(0x1b4 + 4 * i, Byte.toUnsignedInt(store[331 + i]) * 0x7800);
                }
            }
            if (store[37] != 0) {
                for (int i = 0; i < 16; i++) {
                    int record = 0x21 + 22 * i;
                    expected.putInt(record, 0x10016);
                    for (int member = 0; member < 4; member++) {
                        expected.putInt(record + 4 + 4 * member, fields.getInt(54 + 64 * member + 4 * i));
                    }
                    expected.put(record + 20, store[310 + i]);
                    expected.put(record + 21, store[38 + i]);
                }
            }
            if (store[327] != 0) expected.putInt(0x1ec, expected.getInt(0x1ec) | 4);
            emu.writeMemory(absolute(BUFFER), store);
            emu.writeMemory(absolute(table), original);
            emu.writeRegister("RBX", BUFFER);
            emu.writeRegister("RAX", table);
            emu.writeRegister("R8", table);
            stepTo(emu, 0x9e4, rva(0xbae));
            require(Arrays.equals(expected.array(), emu.readMemory(absolute(table), original.length)),
                    "PMF packed policy projection and untouched output bytes");
        }
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RBP", STACK + 0x100);
            emu.writeRegister("RAX", status);
            long end = stepTo(emu, 0xd71, rva(0xd7c), rva(0xdc5));
            require(end == rva(status < 0 ? 0xdc5 : 0xd7c), "PMF first read error/warning branch");
        }
        return masks.length + 3;
    }

    private int pxeUriGate(EmulatorHelper emu) throws Exception {
        long entry = BUFFER + 0x800;
        long context = BUFFER + 0x1000;
        // IPv4 policy, IPv6 policy, context flag, stored family, child selector (0 means skipped).
        int[][] cases = {{0, 1, 0, 0, 0}, {1, 0, 0, 0, 4}, {255, 0, 1, 0, 4},
                         {1, 0, 1, 1, 0}, {0, 1, 1, 1, 5}, {0, 255, 255, 1, 5},
                         {0, 1, 0, 1, 0}, {255, 255, 1, 2, 0}, {255, 255, 1, 255, 0}};
        for (int[] fixture : cases) {
            emu.writeRegister("R15", BUFFER);
            emu.writeRegister("RBX", entry);
            emu.writeRegister("R14", context);
            emu.writeRegister("RDX", 0);
            putByte(emu, BUFFER + 0x44, fixture[0]);
            putByte(emu, BUFFER + 0x45, fixture[1]);
            putByte(emu, context + 0x320, fixture[2]);
            putByte(emu, entry + 8, fixture[3]);
            long end = stepTo(emu, 0x1fc4, rva(0x2002), rva(0x200f));
            require(end == rva(fixture[4] == 0 ? 0x200f : 0x2002), "PXE URI family gate");
            if (fixture[4] != 0) {
                require(emu.readRegister("RDX").longValue() == fixture[4]
                        && emu.readRegister("R8").longValue() == entry + 0x29
                        && emu.readRegister("RCX").longValue() == context, "PXE URI child arguments");
            }
        }
        return cases.length;
    }

    private int dialogCallback(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int action : new int[] {0, 1, 2, 3, 4, 5, 255}) {
            for (int pointers = 0; pointers < 4; pointers++) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RDX", action);
                put64(emu, STACK, RETURN);
                put64(emu, STACK + 0x28, (pointers & 1) != 0 ? BUFFER : 0);
                put64(emu, STACK + 0x30, (pointers & 2) != 0 ? BUFFER + 8 : 0);
                put64(emu, BUFFER, 0x1234);
                put64(emu, BUFFER + 8, 0x5678);
                stepTo(emu, 0x7b0, RETURN);
                boolean valid = (pointers & 2) != 0 && ((pointers & 1) != 0 || action == 3 || action == 4);
                long expected = !valid ? INVALID_PARAMETER
                    : (action == 0 || action == 3 || action == 4) ? 0 : 0x8000000000000003L;
                require(emu.readRegister("RAX").longValue() == expected, "Dialog action result");
                require(get64(emu, BUFFER) == 0x1234 && get64(emu, BUFFER + 8) == 0x5678,
                        "Dialog action leaves both value and request unchanged");
                checked++;
            }
        }
        return checked;
    }

    private int umaSync(EmulatorHelper emu) throws Exception {
        int checked = 0;
        int[] sizes = {0, 512, -1, 131072};
        for (int mode : new int[] {0, 1, 2, 15, 255}) {
            for (int size : sizes) {
                int automatic = size == 512 ? 2 : 255;
                emu.writeRegister("RBP", BUFFER);
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RDX", mode);
                emu.writeRegister("RCX", Integer.toUnsignedLong(size));
                emu.writeRegister("RAX", 0);
                emu.writeRegister("RDI", mode == 255 ? NOT_FOUND : 0);
                putByte(emu, BUFFER + 0x618, automatic);
                putByte(emu, BUFFER + 0xd6, mode);
                put32(emu, BUFFER + 0xd7, size);
                putByte(emu, BUFFER + 0xdb, mode == 0 ? automatic : 0);
                long end = stepTo(emu, 0x13fc, rva(0x143f), rva(0x147d));
                require(end == rva(mode != 0 && mode != 255 ? 0x143f : 0x147d),
                        "UMA auto-level write is changed-value and service-status gated");
                require(readByte(emu, BUFFER + 0xdb) == (mode == 255 ? 0 : automatic),
                        "UMA staged auto-level byte");
                checked++;
            }
        }
        for (int size : sizes) {
            for (boolean matches : new boolean[] {true, false}) {
                emu.writeRegister("RBP", BUFFER);
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("R9", BUFFER + 0x1000);
                emu.writeRegister("RBX", 0);
                put64(emu, STACK + 0x38, BUFFER + 0x1200);
                putByte(emu, BUFFER + 0x610, 1);
                put32(emu, STACK + 0x34, size);
                put64(emu, BUFFER + 0x1008, (Integer.toUnsignedLong(size) << 20) + (matches ? 0 : 1));
                long end = stepTo(emu, 0x1360, rva(0x13a9), rva(0x13fc));
                require(end == rva(matches ? 0x13fc : 0x13a9), "UMA explicit-size match");
                require(readByte(emu, BUFFER + 0x610) == (matches ? 1 : 2)
                        && read32(emu, STACK + 0x34) == (matches ? size : -1),
                        "UMA mismatch fallback staging");
                checked++;
            }
        }
        return checked;
    }

    private int cloudConfirm(EmulatorHelper emu) throws Exception {
        int checked = 0;
        emu.writeRegister("RBX", 11);
        emu.writeRegister("RDI", 1);
        stepTo(emu, 0x137a3, rva(0x1398b));
        require(emu.readRegister("R12").longValue() == 13, "Cloud confirmation initializes Enter character");
        checked++;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int choice : new int[] {0, 1, 2}) {
                emu.writeRegister("RBX", 11);
                emu.writeRegister("RAX", status);
                emu.writeRegister("RBP", BUFFER);
                emu.writeRegister("RSI", BUFFER + 0x200);
                emu.writeRegister("R12", 13);
                putByte(emu, BUFFER + 0xb2, choice);
                put32(emu, BUFFER + 0x200, -1);
                stepTo(emu, 0x13baf, rva(0x13c0d));
                require(read32(emu, BUFFER + 0x200) == (status >= 0 && choice == 0 ? 0x000d0000 : 0x17),
                        "Cloud dialog returns Enter only on its accepted control path");
                checked++;
            }
        }
        return checked;
    }

    private int ip6Restore(EmulatorHelper emu) throws Exception {
        int checked = 0;
        long tooSmall = 0x8000000000000005L;
        emu.writeRegister("RSP", STACK);
        emu.writeRegister("RCX", BUFFER);
        emu.writeRegister("RDX", BUFFER + 0x800);
        stepTo(emu, 0x76b0, rva(0x76f5));
        long frame = emu.readRegister("RBP").longValue();
        long frameStack = emu.readRegister("RSP").longValue();
        require(emu.readRegister("RCX").longValue() == BUFFER
                && emu.readRegister("RDX").longValue() == rva(0x15e70)
                && emu.readRegister("R8").longValue() == 0
                && emu.readRegister("R9").longValue() == frame + 0x40
                && get64(emu, frame + 0x40) == 0 && get64(emu, frameStack + 0x20) == 0,
                "IPv6 startup variable probe tuple");
        checked++;
        for (long status : new long[] {0, 1, NOT_FOUND, tooSmall, INVALID_PARAMETER}) {
            emu.writeRegister("RAX", status);
            long end = stepTo(emu, 0x76f8, rva(0x770b), rva(0x7877));
            require(end == rva(status == tooSmall ? 0x770b : 0x7877), "IPv6 restore exact probe status");
            if (status != tooSmall) {
                require(emu.readRegister("RAX").longValue() == status, "IPv6 nonallocating early return status");
            }
            checked++;
        }
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            emu.writeRegister("RAX", status);
            emu.writeRegister("RBP", frame);
            emu.writeRegister("RBX", BUFFER + 0xa00);
            put64(emu, frame + 0x40, 128);
            long end = stepTo(emu, 0x774b, rva(0x775a), rva(0x7840));
            require(end == rva(status >= 0 ? 0x775a : 0x7840), "IPv6 second read status gate");
            if (status >= 0) {
                require(emu.readRegister("RCX").longValue() == BUFFER + 0xa00
                        && emu.readRegister("RDX").longValue() == 128, "IPv6 checksum uses returned size");
            }
            checked++;
        }
        for (int checksum : new int[] {0, 1, 0xffff}) {
            emu.writeRegister("RAX", checksum);
            require(stepTo(emu, 0x775f, rva(0x776b), rva(0x7840))
                    == rva(checksum == 0xffff ? 0x776b : 0x7840), "IPv6 checksum result gate");
            checked++;
        }
        return checked;
    }

    private int aodDxeRoutes(EmulatorHelper emu) throws Exception {
        int checked = 0;
        long name = rva(0x2cac8);
        long guid = rva(0x12e80);
        long out = BUFFER + 0x800;
        emu.writeRegister("RSP", STACK);
        emu.writeRegister("RCX", name);
        emu.writeRegister("RDX", out);
        stepTo(emu, 0x6ae0, rva(0x6b2e));
        long frame = emu.readRegister("RSP").longValue();
        long size = emu.readRegister("R9").longValue();
        require(emu.readRegister("RCX").longValue() == name && emu.readRegister("RDX").longValue() == guid
                && get64(emu, frame + 0x20) == 0 && get64(emu, size) == 0, "AOD DXE probe arguments");
        checked++;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            emu.writeRegister("RSP", frame);
            emu.writeRegister("RDI", out);
            emu.writeRegister("RBX", BUFFER);
            emu.writeRegister("RAX", status);
            put64(emu, frame + 0x50, 0x312);
            put32(emu, BUFFER, 0x312);
            long end = stepTo(emu, 0x6bbd, rva(0x6bd7), rva(0x6c05));
            require(end == rva(status < 0 ? 0x6bd7 : 0x6c05), "AOD second read status");
            if (status >= 0) {
                require(get64(emu, out) == BUFFER && emu.readRegister("RAX").longValue() == status,
                        "AOD verified buffer return and status");
            }
            checked++;
        }
        int[] callers = {0x9dc9, 0x9e55};
        int[] calls = {0x9dd8, 0x9e64};
        int[] reject = {0x9e06, 0x9e92};
        for (int i = 0; i < callers.length; i++) {
            for (long status : new long[] {0, 1, NOT_FOUND}) {
                emu.writeRegister("RSP", STACK);
                stepTo(emu, callers[i], rva(calls[i]));
                require(emu.readRegister("RCX").longValue() == name
                        && emu.readRegister("RDX").longValue() == STACK + 0x88, "AOD caller output binding");
                put64(emu, STACK + 0x88, BUFFER);
                putByte(emu, BUFFER + 0x38, 10);
                putByte(emu, BUFFER + 0x39, 20);
                emu.writeRegister("RAX", status);
                long end = stepTo(emu, calls[i] + 5, rva(reject[i]), rva(0x9f83));
                require(end == rva(status < 0 ? reject[i] : 0x9f83), "AOD selector fallback status");
                if (status >= 0) {
                    require(emu.readRegister("RAX").longValue() == 10L * (i + 1), "AOD fallback field origin");
                }
                checked++;
            }
        }
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int backup : new int[] {0, 1}) {
                emu.writeRegister("RAX", status);
                emu.writeRegister("R14", backup);
                long end = stepTo(emu, 0x6c72, rva(0x6c7f), rva(0x6ccb));
                require(end == rva(status >= 0 && backup != 0 ? 0x6c7f : 0x6ccb), "AOD secondary write gate");
                checked++;
            }
        }
        return checked;
    }

    private int frontBdsCheckpoint(EmulatorHelper emu) throws Exception {
        int checked = 0;
        long node = BUFFER + 8;
        for (int removed : new int[] {0, 1, 255}) {
            emu.writeRegister("R15", node);
            putByte(emu, node + 0x58, removed);
            long end = stepTo(emu, 0x133ed, rva(0x133fa), rva(0x13405));
            require(end == rva(removed == 0 ? 0x133fa : 0x13405), "BDS skips disabled checkpoint callback nodes");
            if (removed == 0) {
                require(emu.readRegister("RCX").longValue() == 0
                        && emu.readRegister("RDX").longValue() == BUFFER,
                        "BDS invokes the callback with its owning checkpoint handle");
            }
            checked++;
        }
        return checked;
    }

    private int frontEnrollment(EmulatorHelper emu) throws Exception {
        int checked = 0;
        emu.writeRegister("RSP", STACK);
        stepTo(emu, 0x4fe, rva(0x517));
        require(emu.readRegister("RCX").longValue() == rva(0x8bd8)
                && emu.readRegister("RDX").longValue() == rva(0x1edc)
                && emu.readRegister("R8").longValue() == 8
                && emu.readRegister("R9").longValue() == STACK + 0x68,
                "Front Page checkpoint GUID, callback and priority");
        checked++;
        for (long status : new long[] {0, 5, NOT_FOUND}) {
            emu.writeRegister("RAX", status);
            long end = stepTo(emu, 0x51c, rva(0x524), rva(0x56b));
            require(end == rva(status < 0 ? 0x56b : 0x524), "Front Page checkpoint registration precedes LoadFile");
            checked++;
            emu.writeRegister("RAX", status);
            end = stepTo(emu, 0x1592, rva(0x159b), rva(0x18ce));
            require(end == rva(status < 0 ? 0x18ce : 0x159b), "Front Page browser protocol prerequisite");
            checked++;
        }
        for (long handle : new long[] {0, BUFFER}) {
            put64(emu, rva(0x1d7a88), handle);
            long end = stepTo(emu, 0x1ebc, rva(0x1ec6), rva(0x1ecb));
            require(end == rva(handle == 0 ? 0x1ecb : 0x1ec6), "Front Page LoadFile cached HII handle gate");
            checked++;
        }
        return checked;
    }

    private int systemConfigMirror(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int variant = 0; variant < 6; variant++) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RCX", variant == 0 ? 0 : BUFFER);
            putByte(emu, BUFFER + 0x18, variant == 1 ? 1 : 0);
            put64(emu, BUFFER + 0x28, get64(emu, rva(0x374a8)) + (variant == 2 ? 1 : 0));
            put64(emu, BUFFER + 0x30, get64(emu, rva(0x374b0)) + (variant == 3 ? 1 : 0));
            put64(emu, BUFFER + 0x38, BUFFER + 0x600);
            long end = stepTo(emu, 0x5cb0, rva(0x5ce4), rva(0x5cf2));
            require(end == rva(variant < 4 ? 0x5cf2 : 0x5ce4), "SystemConfig descriptor GUID and type gate");
            if (variant >= 4) {
                require(emu.readRegister("RCX").longValue() == BUFFER + 0x600
                        && emu.readRegister("RDX").longValue() == rva(0x38fb0),
                        "SystemConfig descriptor name comparison");
                emu.writeRegister("RAX", variant == 4 ? 0 : 1);
                stepTo(emu, 0x5ce9, rva(0x5cf4));
                require((emu.readRegister("RAX").longValue() & 0xff) == (variant == 4 ? 1 : 0),
                        "SystemConfig equality accepts only exact name");
            }
            checked++;
        }
        int[][] slices = {{230, 224, 4}, {230, 226, 6}, {230, 229, 1}, {230, 230, 4},
                          {700, 226, 6}, {700, 699, 2}, {700, 700, 0}};
        for (int[] slice : slices) {
            emu.writeRegister("R9", BUFFER);
            emu.writeRegister("R15", slice[1]);
            emu.writeRegister("R14", slice[2]);
            emu.writeRegister("RDI", BUFFER + 0x800);
            put32(emu, BUFFER + 0x40, slice[0]);
            put64(emu, BUFFER + 0x50, BUFFER + 0xa00);
            long end = stepTo(emu, 0x7afb, rva(0x7b05), rva(0x7b45));
            require(end == rva(slice[1] < slice[0] ? 0x7b05 : 0x7b45),
                    "SystemConfig destination extent gate");
            if (slice[1] < slice[0]) {
                emu.writeRegister("RAX", 1);
                stepTo(emu, 0x7b0a, rva(0x7b3d));
                require(emu.readRegister("RCX").longValue() == BUFFER + 0xa00 + slice[1]
                        && emu.readRegister("RDX").longValue() == BUFFER + 0x800
                        && emu.readRegister("R8").longValue() == Math.min(slice[0] - slice[1], slice[2]),
                        "SystemConfig bounded shadow copy operands");
            }
            checked++;
        }
        return checked;
    }

    private int cbsUsb4Projection(EmulatorHelper emu) throws Exception {
        int checked = 0;
        int[][] fields = {
            {0x192, 0x1886, 0x1891, 0x189d, 0x18a3, 0xb40000},
            {0x193, 0x18a3, 0x18ae, 0x18ba, 0x18c6, 0xfc040},
            {0x195, 0x18e8, 0x18f3, 0x18ff, 0x190b, 0xfc050},
        };
        for (int[] field : fields) {
            for (int value : new int[] {0, 1, 2, 15, 255}) {
                emu.writeRegister("ESI", BUFFER);
                emu.writeRegister("ESP", STACK);
                emu.writeRegister("EDI", rva(0x2040));
                emu.writeRegister("EBX", 0);
                putByte(emu, BUFFER + field[0], value);
                long end = stepTo(emu, field[1], rva(field[2]), rva(field[4]));
                require(end == rva(value == 15 ? field[4] : field[2]), "CBS Auto skips PCD");
                if (value != 15) {
                    stepTo(emu, field[2] + 5, rva(field[3]));
                    require(read32(emu, STACK - 12) == (int) rva(0x2040)
                            && read32(emu, STACK - 8) == field[5]
                            && (read32(emu, STACK - 4) & 0xff) == value, "CBS PCD setter tuple");
                }
                checked++;
            }
        }
        int[][] tunnels = {
            {0x194, 0x18c6, 0x18d6, 0x18e2, 0x18e8, 0xfc043},
            {0x196, 0x190b, 0x191b, 0x1927, 0x192d, 0xfc053},
        };
        for (int[] tunnel : tunnels) {
            for (int router : new int[] {0, 1, 15}) {
                for (int value : new int[] {0, 1, 15}) {
                    emu.writeRegister("EBX", router);
                    emu.writeRegister("ESI", BUFFER);
                    emu.writeRegister("ESP", STACK);
                    emu.writeRegister("EDI", rva(0x2040));
                    putByte(emu, BUFFER + tunnel[0], value);
                    long end = stepTo(emu, tunnel[1], rva(tunnel[2]), rva(tunnel[4]));
                    boolean submit = router == 1 && value != 15;
                    require(end == rva(submit ? tunnel[2] : tunnel[4]), "CBS router and tunnel override gate");
                    if (submit) {
                        stepTo(emu, tunnel[2] + 5, rva(tunnel[3]));
                        require(read32(emu, STACK - 8) == tunnel[5]
                                && (read32(emu, STACK - 4) & 0xff) == value, "CBS tunnel setter tuple");
                    }
                    checked++;
                }
            }
        }
        return checked;
    }

    private int usb4Consumer(EmulatorHelper emu, boolean pei) throws Exception {
        int checked = 0;
        long gate = pei ? 0x3eb : 0x3a1;
        long enabled = pei ? 0x401 : 0x3a5;
        long disabled = pei ? 0x3f2 : 0x3ca;
        for (int value : new int[] {0, 1, 2, 255}) {
            emu.writeRegister("EAX", value);
            if (pei) {
                emu.writeRegister("ESP", STACK);
            }
            long end = stepTo(emu, gate, rva(enabled), rva(disabled));
            require(end == rva(value == 0 ? disabled : enabled), "USB4 consumer boolean gate");
            checked++;
        }
        return checked;
    }

    private int acpiOverrideScope(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int sig : new int[] {0x54445344, 0x54445353, 0x50434146}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RCX", BUFFER + 0x800);
            emu.writeRegister("RDX", BUFFER);
            emu.writeRegister("R8", 0x40);
            emu.writeRegister("R9", BUFFER + 0x900);
            put32(emu, BUFFER, sig);
            put32(emu, BUFFER + 4, 0x40);
            long end = stepTo(emu, 0x680, rva(0x6ab), rva(0x72c));
            require(end == rva(sig == 0x54445344 ? 0x6ab : 0x72c), "ACPI wrapper signature scope");
            if (end == rva(0x72c)) {
                require(emu.readRegister("RDX").longValue() == BUFFER
                        && emu.readRegister("R8").longValue() == 0x40,
                        "ACPI wrapper tail call preserves the SSDT or other table argument");
            }
            checked++;
        }
        for (boolean marker : new boolean[] {false, true}) {
            for (boolean opcode : new boolean[] {false, true}) {
                emu.writeRegister("RDX", BUFFER + 6);
                putByte(emu, BUFFER - 1, opcode ? 0x80 : 0x81);
                put32(emu, BUFFER, marker ? 0x564e5148 : 0);
                put64(emu, rva(0x10c0), BUFFER + 0x600);
                long end = stepTo(emu, 0x6bf, rva(0x6ce), rva(0x6e2));
                require(end == rva(marker && opcode ? 0x6ce : 0x6e2), "ACPI DSDT marker and opcode");
                checked++;
            }
        }
        return checked;
    }

    private int acpiProviderScope(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (boolean table : new boolean[] {false, true}) {
            for (boolean key : new boolean[] {false, true}) {
                for (boolean length : new boolean[] {false, true}) {
                    emu.writeRegister("RSI", key ? BUFFER + 0x300 : 0);
                    emu.writeRegister("RDX", table ? BUFFER : 0);
                    emu.writeRegister("R8", 0x40);
                    put32(emu, BUFFER + 4, length ? 0x40 : 0x44);
                    long end = stepTo(emu, 0xe7e, rva(0xe9c), rva(0xf7a));
                    require(end == rva(table && key && length ? 0xe9c : 0xf7a),
                            "ACPI provider validates pointers and supplied table length");
                    checked++;
                }
            }
        }
        for (int action : new int[] {0, 1, 2, 3}) {
            for (int replacementSize : new int[] {0x3c, 0x40, 0x44}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RDI", BUFFER);
                emu.writeRegister("RBX", BUFFER + 0x100);
                emu.writeRegister("R14", BUFFER + 0x400);
                emu.writeRegister("RSI", BUFFER + 0x500);
                put32(emu, STACK + 0x24, action);
                put32(emu, BUFFER + 4, 0x40);
                put32(emu, BUFFER + 0x104, replacementSize);
                put64(emu, BUFFER + 0x400, BUFFER);
                putByte(emu, BUFFER + 0x500, 0);
                stepTo(emu, 0x2232, rva(0x2258), rva(0x225b));
                boolean useReplacement = action == 2 && replacementSize <= 0x40;
                require(get64(emu, BUFFER + 0x400) == BUFFER + (useReplacement ? 0x100 : 0),
                        "ACPI provider replacement is conditional");
                checked++;
            }
        }
        return checked;
    }

    private int acpiOemHeader(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (String tableId : new String[] {"CAM1    ", "CAM11   ", "UPEP\0\0\0\0", "Hetero\0\0"}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RCX", BUFFER);
            put32(emu, BUFFER, 0x54445353);
            emu.writeMemory(absolute(BUFFER + 0x10),
                            tableId.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            long end = stepTo(emu, 0x870, rva(0x8f4), rva(0x9b0));
            require(end == rva(tableId.startsWith("Hetero") ? 0x9b0 : 0x8f4),
                    "OEM header callback uses a distinct table-ID exemption");
            checked++;
        }
        return checked;
    }

    private int acpiOverrideHeader(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int signature : new int[] {0x54445353, 0x54544353, 0x53434146, 0x54425057}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RCX", BUFFER);
            put32(emu, BUFFER, signature);
            long end = stepTo(emu, 0x814, rva(0x876), rva(0x8a8));
            require(end == rva(signature == 0x54445353 ? 0x8a8 : 0x876),
                    "ACPI Override checkpoint treats SSDT and SCTT signatures separately");
            checked++;
        }
        return checked;
    }

    private int aodSmmStorage(EmulatorHelper emu) throws Exception {
        int checked = 0;
        long[] statuses = {0, 1, NOT_FOUND};
        emu.writeRegister("RSP", STACK);
        emu.writeRegister("RCX", BUFFER);
        stepTo(emu, 0x69ac, rva(0x69e9));
        long sp = emu.readRegister("RSP").longValue();
        require(emu.readRegister("RDX").longValue() == 2
                && emu.readRegister("R9").longValue() == rva(0x5dfc)
                && get64(emu, sp + 0x20) == rva(0x9fc0), "AOD SMM type 2 registration identity");
        checked++;
        emu.writeRegister("RSP", STACK);
        emu.writeRegister("RBP", BUFFER);
        emu.writeRegister("R12", 0);
        emu.writeRegister("R15", BUFFER + 0x100);
        stepTo(emu, 0x1ec3, rva(0x1ee4));
        require(emu.readRegister("RCX").longValue() == BUFFER + 0x100
                && emu.readRegister("RDX").longValue() == rva(0x9010)
                && get64(emu, BUFFER + 0x50) == 0 && get64(emu, STACK + 0x20) == 0,
                "AOD SMM variable probe arguments");
        checked++;
        for (long status : statuses) {
            for (int size : new int[] {0x2b, 0x2c, 0x320}) {
                for (boolean match : new boolean[] {false, true}) {
                    emu.writeRegister("RSP", STACK);
                    emu.writeRegister("RBP", BUFFER);
                    emu.writeRegister("RBX", BUFFER + 0x100);
                    put32(emu, BUFFER + 0x100, size + (match ? 0 : 1));
                    put64(emu, BUFFER + 0x50, size);
                    emu.writeRegister("RAX", status);
                    long end = stepTo(emu, 0x1f64, rva(0x1f80), rva(0x1f9c));
                    require(end == rva(status >= 0 && size >= 0x2c && match ? 0x1f9c : 0x1f80),
                            "AOD SMM second read status and header size");
                    checked++;
                }
            }
        }
        emu.writeRegister("RSP", STACK);
        emu.writeRegister("RBP", BUFFER);
        emu.writeRegister("R12", BUFFER + 0x100);
        emu.writeRegister("R14", 0x320);
        emu.writeRegister("R15", BUFFER + 0x500);
        emu.writeMemory(absolute(BUFFER + 0x100),
                        ("AodSetupStx" + '\0').getBytes(java.nio.charset.StandardCharsets.UTF_16LE));
        stepTo(emu, 0x205e, rva(0x207a));
        requireAodSmmWrite(emu, BUFFER + 0x100);
        checked++;
        stepTo(emu, 0x20a9, rva(0x20ec));
        requireAodSmmWrite(emu, BUFFER - 0x48);
        byte[] name = ("AodSetupStxLast" + '\0').getBytes(java.nio.charset.StandardCharsets.UTF_16LE);
        require(java.util.Arrays.equals(name, emu.readMemory(absolute(BUFFER - 0x48), name.length)),
                "AOD SMM snapshot format");
        checked++;
        long descriptor = BUFFER + 0x700;
        for (int selector : new int[] {0, 1, 2}) {
            for (int available : new int[] {0, 1, 2}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("R8", BUFFER);
                put64(emu, rva(0xac78), available == 0 ? 0 : descriptor);
                putByte(emu, descriptor + 0x30, available == 2 ? 1 : 0);
                putByte(emu, BUFFER + 0x38, selector);
                putByte(emu, BUFFER + 0x39, 1);
                putByte(emu, BUFFER + 0x198, 2);
                put32(emu, BUFFER + 0x199, 0x22221111);
                put32(emu, BUFFER + 0x19d, 0x00003333);
                putByte(emu, descriptor + 0x7e, 3);
                putByte(emu, descriptor + 0x7f, 5);
                long end = stepTo(emu, 0x687c, rva(0x69a2), rva(0x69a4));
                boolean applied = selector == 1 && available == 2;
                boolean rejected = selector == 1 && available == 1;
                require(end == rva(rejected ? 0x69a4 : 0x69a2), "AOD SMM profile gate");
                require(Byte.toUnsignedInt(emu.readMemory(absolute(BUFFER + 0x198), 1)[0])
                        == (applied ? 1 : 2), "AOD SMM profile replaces the working control mode");
                require(read32(emu, BUFFER + 0x199) == (applied ? 0x00fa0096 : 0x22221111)
                        && (read32(emu, BUFFER + 0x19d) & 0xffff) == (applied ? 150 : 0x3333),
                        "AOD SMM profile derives working fields from a separate descriptor");
                checked++;
            }
        }
        for (int mode : new int[] {0, 1, 2, 3, 255}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RBX", BUFFER);
            putByte(emu, BUFFER + 0x198, mode);
            long end = stepTo(emu, 0x6a34, rva(0x6a40), rva(0x6a9a));
            require(end == rva(mode == 1 || mode == 2 ? 0x6a40 : 0x6a9a), "AOD SMM consumer selector");
            checked++;
        }
        return checked;
    }

    private void requireAodSmmWrite(EmulatorHelper emu, long name) throws Exception {
        require(emu.readRegister("RCX").longValue() == name
                && emu.readRegister("RDX").longValue() == rva(0x9010)
                && emu.readRegister("R8").longValue() == 7
                && emu.readRegister("R9").longValue() == 0x320
                && get64(emu, STACK + 0x20) == BUFFER + 0x500, "AOD SMM write arguments");
    }

    private int cloudSelectedOption(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (String title : new String[] {"Reinstall Windows from Cloud", "reinstall Windows from Cloud", "Other"}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RSI", BUFFER);
            put64(emu, BUFFER + 0x80, BUFFER + 0x400);
            emu.writeMemory(absolute(BUFFER + 0x400),
                            (title + '\0').getBytes(java.nio.charset.StandardCharsets.UTF_16LE));
            long end = stepTo(emu, 0x91d4, rva(0x9507), rva(0x91f0));
            require(end == rva(title.equals("Reinstall Windows from Cloud") ? 0x9507 : 0x91f0),
                    "Cloud title selects the native confirmation branch");
            checked++;
        }
        for (int value : new int[] {0, 1, 2, 255}) {
            for (long status : new long[] {0, 1, NOT_FOUND}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RBP", BUFFER);
                emu.writeRegister("R15", 0);
                stepTo(emu, 0x1b867, rva(0x1b888));
                require(emu.readRegister("RCX").longValue() == rva(0x35c18)
                        && emu.readRegister("RDX").longValue() == rva(0x32760)
                        && emu.readRegister("R9").longValue() == BUFFER + 0x160
                        && get64(emu, BUFFER + 0x30) == 700, "Cloud cleanup uses its own named Setup read");
                putByte(emu, BUFFER + 0x3f3, value);
                emu.writeRegister("RAX", status);
                stepTo(emu, 0x1b88d, rva(0x1b8af));
                require((emu.readRegister("RDI").longValue() & 0xff) == (value == 0 ? 1 : 0),
                        "Cloud cleanup considers the supplied byte");
                checked++;
            }
        }
        for (int option : new int[] {3, 7, 11, 13}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RCX", option);
            emu.writeRegister("RDX", BUFFER);
            emu.writeRegister("R8", BUFFER + 0x100);
            put32(emu, BUFFER, 0x00070003);
            put32(emu, BUFFER + 4, 11);
            put64(emu, BUFFER + 0x100, 6);
            stepTo(emu, 0x1d3d4, rva(0x1d42c));
            require(get64(emu, BUFFER + 0x100) == (option == 13 ? 6 : 4), "Cloud option list size");
            int kept = switch (option) {
                case 3 -> 0x000b0007;
                case 7 -> 0x000b0003;
                default -> 0x00070003;
            };
            require(read32(emu, BUFFER) == kept, "Cloud option list compaction");
            checked++;
        }
        emu.writeRegister("RSP", STACK);
        stepTo(emu, 0x1d445, rva(0x1d465));
        require(emu.readRegister("RDX").longValue() == rva(0x30610)
                && emu.readRegister("R8").longValue() == 7
                && emu.readRegister("R9").longValue() == 0 && get64(emu, STACK + 0x20) == 0,
                "Boot option deletion sends no payload");
        return checked + 1;
    }

    private record CloudProducer(long construct, long read, long gate, long lookup, long afterLookup,
                                 long enumerate, long exit, long name, long namespace) {}

    private int cloudProducer(EmulatorHelper emu, CloudProducer route) throws Exception {
        long frame = STACK + 0x100;
        emu.writeRegister("RSP", STACK);
        emu.writeRegister("RBP", frame);
        stepTo(emu, route.construct(), rva(route.read()));
        require(get64(emu, STACK + 0x40) == 0x487050173edbaac4L
                && get64(emu, STACK + 0x48) == 0x4f97f19e1f72c48cL, "CbmrApp file GUID construction");
        require(emu.readRegister("RCX").longValue() == rva(route.name())
                && emu.readRegister("RDX").longValue() == rva(route.namespace())
                && emu.readRegister("R8").longValue() == STACK + 0x70
                && emu.readRegister("R9").longValue() == frame - 0x70
                && get64(emu, STACK + 0x70) == 700, "Cloud Setup read arguments");
        int checked = 1;
        for (int value : new int[] {0, 1, 255}) {
            putByte(emu, frame + 0x223, value);
            for (long status : new long[] {0, 1, NOT_FOUND}) {
                emu.writeRegister("RAX", status);
                long end = stepTo(emu, route.gate(), rva(route.lookup()), rva(route.exit()));
                require(end == rva(value == 0 ? route.exit() : route.lookup()), "Cloud Setup byte gate");
                if (value == 0) {
                    require(emu.readRegister("RAX").longValue() == 0x8000000000000003L,
                            "Cloud disabled returns Unsupported");
                }
                checked++;
            }
        }
        for (int existing : new int[] {0, 1}) {
            emu.writeRegister("RAX", existing);
            long end = stepTo(emu, route.afterLookup(), rva(route.enumerate()), rva(route.exit()));
            require(end == rva(existing == 0 ? route.enumerate() : route.exit()), "Cloud existing option gate");
            if (existing != 0) require(emu.readRegister("RAX").longValue() == 0, "Existing option success");
            checked++;
        }
        return checked;
    }

    private int cloudFileNode(EmulatorHelper emu) throws Exception {
        long frame = STACK + 0x100;
        emu.writeRegister("RSP", STACK);
        emu.writeRegister("RBP", frame);
        stepTo(emu, 0x8e46, rva(0x8e6c));
        stepTo(emu, 0x9690, rva(0x96a8));
        require(read32(emu, frame - 0x38) == 0x140604
                && get64(emu, frame - 0x34) == 0x487050173edbaac4L
                && get64(emu, frame - 0x2c) == 0x4f97f19e1f72c48cL, "BDS reconstructs FV-file node");
        for (int selector : new int[] {0, 0xc, 0xd, 0xe, 255}) {
            put32(emu, STACK + 0x50, selector << 16);
            long end = stepTo(emu, 0x963e, rva(0x964a), rva(0x9971));
            require(end == rva(selector == 0xd ? 0x964a : 0x9971), "BDS specialized FV-file route");
        }
        return 6;
    }

    private int readByte(EmulatorHelper emu, long address) {
        return Byte.toUnsignedInt(emu.readMemory(absolute(address), 1)[0]);
    }

    private long stepTo(EmulatorHelper emu, long start, long... stops) throws Exception {
        emu.writeRegister(emu.getPCRegister(), rva(start));
        for (int step = 0; step < 1600; step++) {
            monitor.checkCancelled();
            long pc = emu.getExecutionAddress().getOffset();
            for (long stop : stops) {
                if (pc == stop) {
                    return pc;
                }
            }
            require(emu.step(monitor), "p-code step at " + Long.toHexString(pc) + " " + emu.getLastError());
        }
        throw new IllegalStateException("p-code instruction limit");
    }

    private long rva(long offset) {
        return currentProgram.getImageBase().add(offset).getOffset();
    }

    private Address absolute(long address) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(address);
    }

    private void put64(EmulatorHelper emu, long address, long data) {
        emu.writeMemory(absolute(address), ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                        .putLong(data).array());
    }

    private long get64(EmulatorHelper emu, long address) {
        return ByteBuffer.wrap(emu.readMemory(absolute(address), 8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private void put32(EmulatorHelper emu, long address, int data) {
        emu.writeMemory(absolute(address), ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
                        .putInt(data).array());
    }

    private int read32(EmulatorHelper emu, long address) {
        return ByteBuffer.wrap(emu.readMemory(absolute(address), 4)).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }
}

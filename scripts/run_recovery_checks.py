#!/usr/bin/env python3
"""One entry point for existing offline verification stages. No hardware access.

Original native leaf slices are opt-in. Missing tool inputs are reported as skips;
--require-all makes any skipped check fail the overall invocation.
"""
import argparse
import hashlib
import json
import shutil
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SPD = "0447e64d0c688aecc1f324603f92610a7c5910f72c529924d56bb6bb6f2b0c01"
PEI = "1ed20987816edd1d3c86782ec38f7a4242229333bd76fa039bc1199509b2f957"
DIAG = "04dfac7b59b3e1b8a4c3a5ba64aa0e3b961aa588274b57329925da8ea96583b3"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work_inventory", type=Path)
    p.add_argument("fd", type=Path)
    p.add_argument("output", type=Path)
    optional_paths = ("z3-library", "iasl", "acpiexec", "emulator-sources", "ghidra-tsv",
                      "matching-seeds", "rea-evidence", "stage56-llvm-library",
                      "stage56-headless", "stage56-rea-ghidra-scripts")
    for opt in optional_paths:
        p.add_argument("--" + opt, type=Path)
    p.add_argument("--legacy-llvm-library", type=Path,
                   help="use a trusted LLVM shared library for Stage 8/11/12/13 instruction checks")
    p.add_argument("--stage57-rea-source", type=Path,
                   help="pinned REA 7 source tree for the isolated Stage 57 source replay")
    p.add_argument("--stage57-raid", action="store_true",
                   help="check the Stage 57 RAID reports and their negative fixtures")
    p.add_argument("--ghidra-tsv-sha256")
    p.add_argument("--audited-native", action="store_true")
    p.add_argument("--only", nargs="+")
    p.add_argument("--require-all", action="store_true")
    a = p.parse_args()
    if bool(a.stage56_headless) != bool(a.stage56_rea_ghidra_scripts):
        p.error("--stage56-headless and --stage56-rea-ghidra-scripts are required together")
    if a.stage57_raid and not a.stage56_llvm_library:
        p.error("--stage57-raid requires --stage56-llvm-library")
    if a.stage56_headless and not a.stage56_llvm_library:
        p.error("--stage56-headless also requires --stage56-llvm-library")
    work, fd, out = (q.resolve() for q in (a.work_inventory, a.fd, a.output))
    if digest(fd) != "5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff":
        raise ValueError("wrong FD")
    inv = work / "inventory"
    pe = lambda h: inv / "local-only/pe" / (h + ".efi")
    for opt in (name.replace("-", "_") for name in optional_paths):
        if getattr(a, opt) is not None:
            setattr(a, opt, getattr(a, opt).resolve())
    tasks = {}
    legacy = (["--llvm-library", a.legacy_llvm_library.resolve(strict=True)]
              if a.legacy_llvm_library else [])

    def task(name, script, args, missing=(), expected=None, outputs=()):
        if name in {"stage8-models", "stage11-fan", "stage12-native", "stage13-gate"}:
            args = args + legacy
        tasks[name] = (script, args, missing, expected, outputs)

    task("source-tree", "check_source_tree.py", [inv, fd])
    task("stage8-xrefs", "dependency_xrefs.py", [inv, out / "xrefs"], outputs=[
        (out / "xrefs/dependency-xrefs.json", "b93c5630f298cb9c5ac203c099521ce6ad95c40020a12cd1ed2ad4766aef3938"),
        (out / "xrefs/debug-index.json", "a753fc50ff42847aeb05a6a88667fbdb5fd5294eb5ffc5d99d76a1199fe32d08")])
    task("stage8-hii", "hii_string_inventory.py", [work / "decoded-main.bin", work / "main-independent.json", work / "hii-candidates.json", out / "hii"], outputs=[
        (out / "hii/hii-strings.json", "1d2bce71f930aa55f216a1c77ad3a1d4c167243e51b6809ec39c55dd14411b53")])
    task("stage8-models", "check_recovered.py", [work, out / "stage8-models", "--z3-library", a.z3_library] + (["--audited-native"] if a.audited_native else []), ["--z3-library"] if a.z3_library is None else [])
    task("stage9-pcd-negative", "test_pcd_inventory.py", [work / "decoded-main.bin", fd], expected="e04124d60526afb5f56e5ef87efcc5c0346e94f3a0ed90c732bb811facaaef82")
    task("stage10-directories", "amd_directory_inventory.py", [fd], expected="00837be3a7dc627098c5f8c9e57522ccbc55f8720bb4c46069c83bb7131e04d4")
    task("stage11-apcb", "apcb_framing.py", [fd], expected="798b668a9be7a5eaef43597b64182bbd5d9e275bbaa5706a6597863c31e58125")
    task("stage11-fan", "fan_evidence.py", [inv], expected="8c8892371eddfc6906a53dc8cc4f7989eeec2b9f9685ea2a56236209e05ac08b")
    task("stage12-native", "verify_fan_read.py", [pe(DIAG)], ["--audited-native"] if not a.audited_native else [], "aeedfc875c718b5860b6bd6a560225359b97145145fd1ab0e886922b0b2d9759")
    task("stage13-gate", "fan_platform_gate.py", [pe(DIAG), work / "decoded-main.bin"], expected="86195c9143855a91067fb5cb3b7cdf462a49bebfd1da7d9f209506bcca2373e7")
    missing_acpi = [name for name, value in (("--iasl", a.iasl), ("--acpiexec", a.acpiexec)) if value is None]
    task("stage14-aml", "aml_fan_inventory.py", [inv, a.iasl, out / "asl-review"], ["--iasl"] if a.iasl is None else [], "88b8d588062c851b42859cdbba4e8ce3d03461d51bccd030a3106d82ab1ede17")
    task("stage14-pmf", "verify_pmf7.py", [inv, a.iasl, a.acpiexec], missing_acpi, "e670fe8c50afbe59db88d71a0d5e0b397ebfad7889fd8ade42a932aeab01232f")
    task("stage15-spd", "verify_spd_cache.py", [work, fd], expected="741bb309f8919d79d209d77ed09b5bc966aa11caf724dab2663131038d68079e")
    task("stage16-wmi", "verify_wmi_rpm.py", [inv, a.iasl, a.acpiexec], missing_acpi, "b1436f5f8d7ec06d7aba5f1b046b21aa8dc130abfdb84b50a8ead666319f0123")
    task("stage17-ec-inventory", "inventory_ec.py", [fd, "--local-views", out / "ec-views"], expected="244dbc8c9959c911a10a55ba628ee24064c0d8fab3569f3bfe1d5d3e9a142ea5")
    task("stage17-reply", "verify_ec_fan_reply.py", [fd], expected="c1e7524afb35219830d2cf86d2e70977400ce5367221b75c82fbe8360561609d")
    task("stage18-pmc", "verify_pmc2_acpi.py", [inv, fd, a.iasl, a.acpiexec], missing_acpi, "6c4ceb5b81aa1103ca799bef7ace9f3e3597e173ea9bdbbfd8b51de3e905e01e")
    missing_speed = [name for name, value in (("--emulator-sources", a.emulator_sources), ("--ghidra-tsv", a.ghidra_tsv)) if value is None]
    task("stage19-speed", "verify_ec_fan_speed.py", [out / "ec-views/common-bank1.bin", a.emulator_sources, a.ghidra_tsv] + (["--ghidra-tsv-sha256", a.ghidra_tsv_sha256] if a.ghidra_tsv_sha256 else []), missing_speed, "8818b522bcc3f9cf7659b1db53bf0bb00a4931978854f8058bdb8a52c2b8cf85")
    task("stage21-alu32", "verify_ec_alu32.py", [fd], expected="745425f56d978f52bf9c74e603c80bec9b317ed156fdec19e5349194727336cc")
    task("stage22-compare", "verify_ec_compare.py", [fd], expected="209aa09c345ba668da794617ad46f991da018e46671ccac4900efa28f6f8443b")
    task("stage22-compare-proof", "prove_ec_compare.py", [fd, a.z3_library], ["--z3-library"] if a.z3_library is None else [], "f47e56a7559e18fc4e71639fa17e9b6ef5f17b2c5c3253cd0930dd902bc34622")
    task("stage22-registry-negative", "test_registry_ranges.py", [inv, fd], expected="5aba10f511718629d0afab715e23d7534c281a61318c5edca07487c4cd882d48")
    task("stage23-code-access", "verify_ec_code_access.py", [fd], expected="3ce4edeb08c6d963bd4ac5fa46384db24f960c840fea18d9d79d6d582c2c5118")
    matching_missing = (["--matching-seeds"] if a.matching_seeds is None else []) + (["clang"] if shutil.which("clang") is None else [])
    task("stage24-match", "match_edk2_memory.py", [inv, out / "matching-local.json", "--seeds", a.matching_seeds], matching_missing, "21b7cbd5a830dd0755492a4b7bc8198cb9afc391636b28fd1ed91c9bd890b4d1")
    task("stage24-match-negative", "../tests/test_match_edk2_memory.py", [inv, out / "matching-local.json"], matching_missing, "586c4b1359cb554c8203ddb6b45338c416610100ab4783b5c4fb403b477b3c2b")
    task("stage25-hob", "verify_spd_hob_build.py", [pe(PEI)], expected="8e81c152d481bf98be2a05c7da0b68889f2aefdf21db2a8f6f529f98d1071afe")
    task("stage25-claims", "check_recovery_claims.py", [])
    task("stage25-claims-negative", "../tests/test_recovery_claims.py", [], expected="9f4b36f567a17dce23dd0c5d6790ed3debb88647d43c66e73a39e85294fdb7b9")
    task("stage25-fan-input-negative", "../tests/test_fan_sampler_inputs.py", [], ["java"] if shutil.which("java") is None else [], "99c2a82e6498152f55aaf13b9a64e2ffeaba74ec3cd4248a0c684375c59ac9b4")
    task("stage26-spd-cache-read", "verify_spd_cache_read.py", [inv], expected="6ca713e77b24de77b3ed5af8a635c59fe525b80fc06a4ab1da1d30c018ffc451")
    task("stage27-spd-read-request", "verify_spd_read_request.py", [inv],
         expected="b8d890633a2db0012d0cf437f2e466571ef182bd9475dd176c8de3b603baa940")
    task("stage27-spd-memory-links", "verify_spd_read_request.py", [inv, "--full-table-fd", fd],
         expected="538275fb765fcbd59b10a6e3343ac934f1e54a5a51569f16f51346ece30c2fa6")
    task("stage30-apob-model", "verify_apob_hob_model.py", [inv],
         expected="63885f6ee82fee4fe502be7413020e590b7c938ea9921f145a27bcb79a8ea1d0")
    task("stage30-rea", "verify_rea_apob.py", [fd, inv, a.rea_evidence],
         ["--rea-evidence"] if a.rea_evidence is None else [],
         "97f0493b49e8ddf7e407783fd755d4bfabff80a302218642256338a1c19cad6e")
    task("stage31-apob-memory-map", "verify_apob_memory_map.py", [inv],
         expected="0c3f9eae4e5ee1c9dee02b8c9412be1e6468ce962db37f49f7f95d00f9f47e88")
    task("stage32-amd-map-builder", "verify_amd_map_builder.py", [inv, fd],
         expected="95038b6c17a6f138716f97bbcc6e09566896ab94a9e86941ee93daac781ef442")
    task("stage33-pei-memory-selection", "verify_pei_memory_selection.py", [inv, fd],
         expected="19a493984de099e320b7e12abd605e4a2602d6ae3a23d2c57d1008dc835012d0")
    task("stage34-pei-memory-placement", "verify_pei_memory_placement.py", [inv, fd],
         expected="60c68854d45c90e389fe350318fe5a2d131f08a1f3c0aa1f15e2a1cb025fac7d")
    task("stage35-stage1-reservation", "verify_stage1_reservation.py", [inv, fd],
         expected="925ced0b94a43ffd67080296179bbff7caccb6a8295ff9434a17098a4de43d52")
    task("stage36-apob-writer", "verify_apob_writer.py", [inv],
         expected="ccada659faedc5c1f44033554cd82bf957ff95c9c056923b92553ad3284f387d")
    task("stage37-apob-hob-build", "verify_apob_hob_build.py", [inv],
         expected="c20911559db4b4c581b1db80e2fd9facd8708a5a354a9af78809f94b7604b252")
    task("stage38-pei-core-hob", "verify_pei_core_hob.py", [inv],
         expected="6be0b2403edaef0a0cc47e5e060696e57abb3a80d86c75f9f2a04c6cb6a07820")
    task("stage39-pei-core-phit", "verify_pei_core_phit.py", [inv],
         expected="c9f22084606467708879ebb7f4c5b62251199a155a6254f9690f8df274d94fb6")
    task("stage40-pei-core-memory", "verify_pei_core_memory.py", [inv, fd],
         expected="12738e99ce8a7e2e90d6e765fcade80d51eb38d403acec941446915d55fe001d")
    task("stage41-pei-core-relocation", "verify_pei_core_relocation.py", [inv],
         expected="54590c071984dd612e6a7650231fb0c9169f056918d6e80b67a57b16100dfbc6")
    task("stage42-pei-core-allocation", "verify_pei_core_allocation.py", [inv],
         expected="a219b2ff90bf4f888f4959b57b7e8a3241638d2e4e6df0b153c667bf8f18a972")
    task("stage43-pei-core-pages", "verify_pei_core_pages.py", [inv],
         expected="1828313772ce66c74b60f40f950aacdf66dcb1c1f75fd3decca65d4e3cbc7f62")
    task("stage44-pei-core-free", "verify_pei_core_free.py", [inv],
         expected="e135104e461a540229454547a9592cc06c879637f5a0679459302e3c87d7dac1")
    task("stage45-pei-core-pool", "verify_pei_core_pool.py", [inv],
         expected="3a776a5580ca64aff449ceefef885f118de0c4457bea2f76a9e7ecfbe66cca98")
    task("stage46-pei-core-aligned", "verify_pei_core_aligned.py", [inv],
         expected="9e2b31ce9330dd5df2d34d004dda3909ee9049465a74b702d56bdb5bcf6a30f7")
    task("stage47-pei-core-guid", "verify_pei_core_guid.py", [inv],
         expected="99495ce4cb453dad3b448e1516440158315f1c0fdd19977c6634ca26e8373fc4")
    task("stage48-amd-soc-heap", "verify_amd_soc_heap.py", [inv],
         expected="05b716d6f10c9ffa3076fd43706b505291a35b5e0f945ea87a0a5c4174e4a431")
    task("stage49-amd-soc-heap-get", "verify_amd_soc_heap_get.py", [inv],
         expected="8ecdf5a4dafb8feb0958e4b18f5d421719d7d9d03c7f9213f68c9ba0a62fb1c8")
    task("stage50-amd-soc-sci2", "verify_amd_soc_sci2.py", [inv],
         expected="b0d057013361432ff3d9c24a087b0ffe4ae4d5c0c04d367450f53312ce2b1aae")
    task("stage51-amd-soc-apob-query", "verify_amd_soc_apob_query.py", [inv],
         expected="3fa7ae76356739bd82639806cbe07644182752f549e5a575bbadf10ffdcce878")
    task("stage52-amd-soc-sci2-full", "verify_amd_soc_sci2_full.py", [inv],
         expected="c3aef2203e0f59d6789c18e84ff47d01fb3884ced9413ca6090c34cef0387445")
    task("stage53-amd-ccx-provider", "verify_amd_ccx_provider.py", [inv],
         expected="2d033a9ea5fc11375b8dc7cb5c96c16945decb6d60b88a625f3e1a845ff13dae")
    task("stage54-pei-core-ppi", "verify_pei_core_ppi.py", [inv],
         expected="12060b1c682d68f2bd3211db5efcab88f958ca4dbcbcb46f370e7e2082c6b3fb")
    stage56_args = ["--work", work, "--fd", fd, "--llvm-library", a.stage56_llvm_library,
                    "--report", out / "stage56-setup.json"]
    if a.stage56_headless:
        stage56_args.extend(["--headless", a.stage56_headless,
                             "--rea-ghidra-scripts", a.stage56_rea_ghidra_scripts])
    task("stage56-setup", "verify_stage56_setup.py", stage56_args,
         ["--stage56-llvm-library"] if a.stage56_llvm_library is None else [])
    task("stage56-flow-negative", "../tests/test_setup_pcode_flow.py", [])
    if a.stage57_rea_source:
        source = a.stage57_rea_source.resolve()
        task("stage57-rea-source", "verify_stage57_rea.py", [source, work, fd])
        task("stage57-rea-negative", "../tests/test_stage57_rea.py", [source, work, fd])
    if a.stage57_raid:
        raid_args = [work, "--llvm-library", a.stage56_llvm_library.resolve()]
        for name, suffix in (("selectors", ""), ("routing", "_routing"), ("decisions", "_decisions"),
                             ("selection", "_selection"), ("providers", "_providers")):
            report = ROOT / "verification" / ("stage57-raid-" + name + ".json")
            task("stage57-raid-" + name, "verify_stage57_raid" + suffix + ".py", raid_args,
                 expected=digest(report))
            task("stage57-raid-" + name + "-negative", "../tests/test_stage57_raid" + suffix + ".py",
                 raid_args if suffix else [work])
        if a.stage57_rea_source:
            span_args = [source, work, fd, "--llvm-library", a.stage56_llvm_library.resolve()]
            task("stage57-rea-ranges", "verify_stage57_rea_ranges.py", span_args,
                 expected=digest(ROOT / "verification/stage57-rea-ranges.json"))
            task("stage57-rea-ranges-negative", "../tests/test_stage57_rea_ranges.py", span_args)
            task("stage57-rea-hii", "verify_stage57_rea_hii.py", [source, work, fd],
                 expected=digest(ROOT / "verification/stage57-rea-hii.json"))
            task("stage57-rea-hii-negative", "../tests/test_stage57_rea_hii.py", [source, work, fd])
            task("stage57-rea-layout", "verify_stage57_rea_layout.py", span_args,
                 expected=digest(ROOT / "verification/stage57-rea-layout.json"))
            task("stage57-rea-layout-negative", "../tests/test_stage57_rea_layout.py", span_args)
    if a.only and "stage24-match-negative" in a.only and "stage24-match" not in a.only:
        p.error("stage24-match-negative also requires stage24-match")
    if a.only and not set(a.only) <= set(tasks):
        p.error("unknown --only task; valid: " + ", ".join(tasks))
    if a.only and "stage19-speed" in a.only and "stage17-ec-inventory" not in a.only:
        p.error("stage19-speed also requires stage17-ec-inventory")
    out.mkdir(exist_ok=False)
    results = {}
    for name, (script, args, missing, expected, outputs) in tasks.items():
        if a.only and name not in a.only:
            results[name] = {"status": "NOT_SELECTED"}
            continue
        if missing:
            results[name] = {"status": "SKIPPED", "missing": missing}
            continue
        log = out / (name + ".stdout")
        try:
            with log.open("xb") as f, (out / (name + ".stderr")).open("xb") as err:
                subprocess.run([sys.executable, str(ROOT / "scripts" / script), *map(str, args)], stdout=f, stderr=err, check=True, timeout=900)
            actual = digest(log)
            if expected and actual != expected:
                raise ValueError("stdout differs from pinned historical report")
            for path, sha in outputs:
                if digest(path) != sha:
                    raise ValueError("generated report hash mismatch: " + path.name)
            results[name] = {"status": "PASS", "stdout_sha256": actual, "pinned_reports_checked": int(expected is not None) + len(outputs)}
            if name == "stage56-flow-negative":
                counts = json.loads(log.read_text())
                results[name]["synthetic_flow_checks"] = counts["run"] - counts["skipped"]
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            results[name] = {"status": "FAIL", "error_type": type(exc).__name__, "log": log.name}
        print(name, results[name]["status"], flush=True)
    summary = {"audited_native_enabled": a.audited_native, "checks": results,
               "scope": "offline selected regression checks, not whole-firmware equivalence"}
    if legacy:
        summary["legacy_llvm_library_sha256"] = digest(legacy[1])
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    bad = {"FAIL", "SKIPPED", "NOT_SELECTED"} if a.require_all else {"FAIL"}
    return int(any(row["status"] in bad for row in results.values()))


if __name__ == "__main__":
    sys.exit(main())

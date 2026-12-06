# Setting lifecycle and coverage

[Stage 56](../STAGE56.md) · [Lifecycle records](../../evidence/setup/lifecycle.json) · [Original code paths](../../evidence/setup/paths-stage56.json)

An IFR question always has a package/stream offset ID. Resolve its FormSet and positional evidence from the existing catalog. The declared store may be a browser buffer, EFI buffer or name/value declaration. A common UUID, field name or byte offset needs evidence of shared effective storage before paths can be merged. Native reads can copy a structure or a prefix before testing a field. The two Setup readers in the first checkpoint illustrate why searching for direct loads only would miss a connection.

| Axis | States | Evidence scope |
| --- | --- | --- |
| Visibility/editability | `VISIBLE`, `HIDDEN`, `CONDITIONAL`, `DISABLED`, `UNREGISTERED`, `UNKNOWN` | Select the browser, form handle and entry route. Record the active registration, suppression, disable or filter rules. |
| Value processing | `ACCEPTED`, `REJECTED`, `NORMALIZED`, `CLAMPED`, `RESET_TO_DEFAULT`, `OVERWRITTEN`, `UNKNOWN` | Select the phase, question/value class and calling path. Record the status, effective value, save and later readback separately. |
| Application | `APPLIED`, `CONDITIONAL_APPLIED`, `STORED_ONLY`, `IGNORED`, `NO_CONSUMER_FOUND`, `UNSUPPORTED_ON_BOARD`, `SUPERSEDED`, `UNKNOWN` | Select the actual consumer and platform context. An install, transport call or hardware command establishes attempted delivery. Application requires independent consumer evidence. |

A lifecycle projection supplies the twelve checkpoints with scoped facts. Its default view marks firmware presence from the original catalog and leaves the subsequent outcomes unresolved unless a matching context contains evidence. Value classes are stored per decision with their prerequisites. In particular, the RAID early main package can reject generic routing and ignore a value in a callback while the browser may handle its working buffer through other calls.

## Query and replay

Run from the repository root. This fetches the original question and store joins plus its reviewed decision paths. Use any existing IFR question ID or an internal field ID such as `FIELD:Setup:a2:1`.

```fish
python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e59ba9
python3 scripts/verify_stage56_setup.py --metrics
```

With the pinned extraction and restored tools, set `work`, `fd`, `llvm_library`, `headless`, and `rea_source` to their absolute paths. Configure the pinned JDK as in [TOOLCHAIN.lock](../../TOOLCHAIN.lock). The output path must be new.

```fish
python3 scripts/run_recovery_checks.py "$work" "$fd" ../stage56-review \
    --only stage56-setup --stage56-llvm-library "$llvm_library" \
    --stage56-headless "$headless" --stage56-rea-ghidra-scripts "$rea_source/bridge/ghidra"
```

Include the ordinary runner options and omit `--only` for the full regression. Without Headless flags the new check still validates original PE coordinates and hashes with GNU/LLVM; the p-code part is recorded as not run.

## Counting rules

The 2,339 IFR records give 1,952 questions with mapped byte-buffer coordinates. The 1,635 distinct declared coordinates group by store kind, GUID, name, declared size, starting byte and width. Field overlaps, actions, name/value IDs and aliases across runtime stores are separate cases. The full unique setting denominator and live interface denominator remain unknown.

Report visibility, editing, value acceptance, persistence, native reads, consumer dispatch, actual application, known ignores, unsupported cases and later overrides independently. Scope reported numerators to context. A scoped `IGNORED` callback contributes to callback coverage only.

## Board evidence boundaries

For `U56-RAID-GATES`, the original declarations and verified install gates establish which fields to investigate. An observation of the standard firmware menu can establish which storage labels are displayed. Read-only OS bus enumeration can corroborate the post-boot storage class and bound driver. A known-boot pre-OS trace is still required to attribute that outcome to a specific marker publisher or effective boot-time value. Report only the menu label, storage class code and driver name. Exclude device paths, serial numbers, addresses and firmware dumps.

For `U56-RAID-LEVEL`, the original later browser callback or consumer is the next missing evidence. Continue from `MyRCVirtDisks` and the later RAID Config Access and browser-buffer helpers. Controller claims require a supported read-only query of observed state or an authorized trace. Static fields do not establish compatible storage topology.

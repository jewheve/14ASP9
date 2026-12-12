# Stage 57 evidence lookup

For the [RAW layout investigation](STAGE57_REA_LAYOUT.md), `python3 scripts/query_stage57.py package HS:decoded-main:87a720 --limit 4` returns the four provisional records. The en-US ID ends in 87a442. `python3 scripts/query_stage57.py rva 0x1864` finds the list request. Use `python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:e06440@0x115d0` for the [provider paths](STAGE57_RAID_PROVIDERS.md). These annotations remain separate from the Stage 56 lifecycle evidence.

For [routing and cache policy](STAGE57_RAID_ROUTING.md), query `python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e59dbe` and reverse-search `python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:e06440@0x197e8`. The scope notes record different checks for an exact route name and an extraction prefix.

For package-specific [RAID review notes](STAGE57_RAID_SELECTORS.md), use `python3 scripts/verify_stage56_setup.py --question Q:decoded-main:e59ba9` or `python3 scripts/verify_stage56_setup.py --lookup function PE:decoded-main:e06440@0x19a40`. The `scope_reviews` list is provisional and receives no lifecycle credit. The first query retains the historical early-handler results with a package-attribution warning.

Use `scripts/review_stage57.py` from the repository root with Python 3. It answers the two review lookups by joining the published evidence when you run a command. The result is JSON with source paths, matching rows and pagination. No firmware extraction or analysis tool installation is needed for the lookups.

| Review question | Command mode | Evidence returned |
| --- | --- | --- |
| Where did analysis stop, and where should I resume? | `stops` | Module identity and SHA-256, stop reason and RVA, PE file offset when mapped, target RVA when recorded, function entries, occurrence counts and pointers to source observations |
| What does this IFR condition reference or scope? | `ifr` | Expression operators and operands, question and rule links, enclosing conditions, scoped questions, forms and options, field identities, matching signatures and references that require review |
| What conditions touch this question or declared field? | `ifr --question` or `ifr --varstore` | The matching conditions with separate roles for expression inputs, question and option scope, enclosing questions and structural candidates |

## Unresolved sites

```bash
python3 scripts/review_stage57.py stops --module SetupUtility --reason direct_call --limit 5
python3 scripts/review_stage57.py stops --module SetupUtility --rva 0x19755
python3 scripts/review_stage57.py stops --site US57-9b2cf7ce234bf356
```

The exact site example points to function entry `0x196a8` and records its analyzer reason and input hash. Use `--entry-rva` to find sites seen from a function entry. The result keeps all other entry contexts for each matched site. Each context carries a `U57-*` ID and JSON pointers into the discovery report. The `US57-*` site ID groups observations on module identity, digest, stop RVA, reason and target. The function entry distinguishes contexts within that site.

The published replay supplies 2,683 observations, 2,683 distinct contexts and 1,831 sites. Use the returned input hash and coordinates to continue a bounded native review. Function names are included where the published variable evidence contains one for that exact entry. For other entries, the RVA identifies the function context. Instruction bytes, per-instruction byte hashes and p-code operation listings for individual stops require local native inputs and exports. See the [discovery report](../../verification/stage57-variable-discovery.json.gz), [module catalog](../../evidence/setup/modules.json) and [coverage report](../../verification/stage57-coverage.json).

## IFR conditions and reverse lookup

```bash
python3 scripts/review_stage57.py ifr --condition C:decoded-main:e58559
python3 scripts/review_stage57.py ifr --question Q:decoded-main:e58548 --role option_scope --limit 5
python3 scripts/review_stage57.py ifr --varstore VS:decoded-main:e583fb --field-offset 0x64 --width 1 --limit 5
python3 scripts/review_stage57.py ifr --formset FS:decoded-main:e583c8 --kind SuppressIf --limit 5
```

In the first example, the condition catalog links `C:decoded-main:e58559` to an individual option of `Select Controller:`. Query the question to see its other option conditions. Query the declaration ID and offset to find every condition linked to that declared coordinate. `--unit bits` selects bit coordinates. Combine `--role expression_input` with a question or field to find predicates that reference it. `--role question_scope` and `--role option_scope` identify scopes recorded by the IFR catalog. `body_candidate` identifies a question in the recorded body range. Each role remains visible in the result so that a dependency cannot be mistaken for a target.

Use `--form` or `--formset` to start from a form or its container. Use `--operator` for a particular expression operation and `--signature` for occurrences with the same normalized predicate and context. For linked rules and questions, the result keeps the catalog candidates and calls out missing or ambiguous matches. `form_scopes` and `formset_scopes` reflect catalog attachments. `forms_in_body` marks structural containment. FormSet registration, browser list filtering and runtime visibility remain separate lifecycle questions. See the [condition catalog](../../evidence/setup/conditions.json), [question catalog](../../evidence/setup/questions.json), [VarStore catalog](../../evidence/setup/varstores.json) and [lifecycle evidence](../../evidence/setup/lifecycle.json).

Use `--limit` and `--offset` to page results, or `--limit 0` for just the count. For the recommended sequence and grouped packets, see the [review priorities](STAGE57_REVIEW_PRIORITIES.md).

#!/usr/bin/env python3
"""Query Stage 57 review evidence in place using only published inputs."""

import argparse
from collections import defaultdict
import gzip
import json
from pathlib import Path

from stage57_prepare_indices import (
    build_conditions, canonical_id, field_span, file_offset_for_rva, module_phase,
)


ROOT = Path(__file__).resolve().parents[1]
SETUP = Path('evidence/setup')
DISCOVERY = Path('verification/stage57-variable-discovery.json.gz')
VARIABLES = SETUP / 'stage57/variable-access-review.json.gz'
IFR_TABLES = ('modules', 'packages', 'formsets', 'forms', 'questions', 'varstores', 'conditions')
STOP_STEPS = {
    'direct_call': 'Verify the recorded target and review the callee summary.',
    'indirect_call': 'Trace the input to the indirect call and retain alternative provenances.',
    'indirect_branch': 'Trace the branch input and review the candidate destinations.',
    'unresolved_load_address': 'Trace the base and index expressions for the load.',
    'unresolved_store_address': 'Trace the base and index expressions for the store.',
    'state_budget': 'Review the entry and path fan-out before changing the analysis budget.',
}


def read(path):
    path = ROOT / path
    opener = gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rt', encoding='utf-8') as stream:
        return json.load(stream)


def indexed(rows):
    return {row['id']: row for row in rows}


def stop_rows(args):
    modules = indexed(read(SETUP / 'modules.json'))
    function_names = defaultdict(set)
    for row in read(VARIABLES)['candidates']:
        for func in row['function_names']:
            function_names[row['module'], row['sha256'], func['entry_rva']].add(func['name'])

    sites = {}
    for module_index, report in enumerate(read(DISCOVERY)['modules']):
        module_id, sha = report['module'], report['sha256']
        module = modules[module_id]
        if args.module and args.module.casefold() not in (module_id.casefold(), (module['name'] or '').casefold()):
            continue
        if module['sha256'] != sha:
            raise ValueError(f'Input digest mismatch for {module_id}')
        for obs_index, obs in enumerate(report.get('stop_observations', [])):
            rva, reason = obs['stop_rva'], obs['reason']
            target, entry = obs['direct_target_rva'], obs['function_entry_rva']
            if (args.rva is not None and args.rva != rva) or (args.reason and args.reason != reason):
                continue
            site_id = canonical_id('US57-', [sha, rva, reason, target])
            if args.site and args.site != site_id:
                continue
            key = (module_id, sha, rva, reason, target)
            if key not in sites:
                sites[key] = {
                    'id': site_id, 'status': 'UNRESOLVED', 'module': module_id,
                    'module_name': module['name'], 'sha256': sha, 'machine': module['machine'],
                    'phase_hint': module_phase(module), 'site_rva': rva,
                    'pe_offset': file_offset_for_rva(module, rva) if rva is not None else None,
                    'reason': reason, 'direct_target_rva': target,
                    'next_step': STOP_STEPS.get(reason, 'Review the reported p-code operation and its inputs.'),
                    'contexts': {},
                }
            contexts = sites[key]['contexts']
            if entry not in contexts:
                contexts[entry] = {
                    'id': canonical_id('U57-', [sha, rva, reason, entry, target]),
                    'function_entry_rva': entry,
                    'published_function_names': sorted(function_names[module_id, sha, entry]),
                    'source_pointers': [], 'states_in_entry': 0,
                }
            context = contexts[entry]
            context['source_pointers'].append(f'/modules/{module_index}/stop_observations/{obs_index}')
            context['states_in_entry'] = max(context['states_in_entry'], obs['states_in_entry'])

    rows = []
    for site in sorted(sites.values(), key=lambda row: (row['module'], row['site_rva'], row['reason'], row['id'])):
        contexts = sorted(site.pop('contexts').values(), key=lambda row: row['id'])
        if args.entry_rva is not None and not any(row['function_entry_rva'] == args.entry_rva for row in contexts):
            continue
        for context in contexts:
            context['occurrence_count'] = len(context['source_pointers'])
        site['contexts'] = contexts
        site['context_count'] = len(contexts)
        site['occurrence_count'] = sum(context['occurrence_count'] for context in contexts)
        rows.append(site)
    return rows


def question_link(question, stores, roles):
    store = stores.get(question.get('varstore'), {})
    span = field_span(question)
    return {
        'question': question['id'], 'prompt': question.get('prompt'), 'roles': sorted(roles),
        'varstore': store.get('id'), 'variable': store.get('name'), 'guid': store.get('guid'),
        'field': {'offset': span[0], 'width': span[1], 'unit': span[2] if len(span) == 3 else 'bytes'}
        if span else None,
    }


def ifr_rows(args):
    tables = {name: read(SETUP / (name + '.json')) for name in IFR_TABLES}
    questions, stores = indexed(tables['questions']), indexed(tables['varstores'])
    conditions = indexed(tables['conditions'])
    structure = build_conditions(tables, ROOT / SETUP / 'conditions.json')
    repeated = {row['signature_id']: row['condition_ids'] for row in structure['repeated_signatures']}

    roles_by_condition = defaultdict(lambda: defaultdict(set))
    options_by_condition = defaultdict(list)
    children_by_condition = defaultdict(list)
    form_scopes = defaultdict(list)
    formset_scopes = defaultdict(list)
    for table, scope in (('forms', form_scopes), ('formsets', formset_scopes)):
        for node in tables[table]:
            for cid in node['conditions']:
                scope[cid].append(node['id'])
    for question in questions.values():
        qid = question['id']
        for cid in question['conditions']:
            roles_by_condition[cid][qid].add('question_scope')
        for index, option in enumerate(question.get('options', [])):
            for cid in option['conditions']:
                roles_by_condition[cid][qid].add('option_scope')
                options_by_condition[cid].append({
                    'question': qid, 'option_index': index, 'label': option.get('label'),
                    'value': option.get('value'),
                })
    for condition in conditions.values():
        for cid in condition['conditions']:
            children_by_condition[cid].append(condition['id'])

    rows = []
    for row in structure['conditions']:
        cid = row['id']
        if (args.condition and cid != args.condition) or (args.kind and row['kind'] != args.kind):
            continue
        if args.formset and args.formset not in (row['formset'], *formset_scopes[cid], *row['affected_formsets']):
            continue
        if args.form and args.form not in (row['form'], *form_scopes[cid], *row['affected_forms']):
            continue
        if ((args.operator and args.operator not in row['operators'])
                or (args.signature and args.signature != row['signature_id'])):
            continue

        source = conditions[cid]
        roles = roles_by_condition[cid]
        for ids in source['question_inputs'].values():
            for qid in ids:
                roles[qid].add('expression_input')
        if source['question']:
            roles[source['question']].add('enclosing_question')
        for qid in row['affected_questions']:
            q = questions[qid]
            if (q['package'] == source['package'] and source['offset'] <= q['offset'] < source['body_end']
                    and (source['form'] is None or q['form'] == source['form'])):
                roles[qid].add('body_candidate')
        links = [question_link(questions[qid], stores, flags) for qid, flags in sorted(roles.items())]
        matches = [link for link in links if question_matches(link, args)]
        if (args.question or args.varstore or args.role) and not matches:
            continue
        rows.append({
            'condition': cid, 'kind': row['kind'], 'status': 'CANDIDATE',
            'module': row['module'], 'package': row['package'], 'formset': row['formset'], 'form': row['form'],
            'offset': row['offset'], 'body_end': row['body_end'], 'expression': row['expression'],
            'operators': row['operator_counts'], 'question_refs': source['question_inputs'],
            'rule_refs': source['rule_inputs'], 'enclosed_by': row['condition_links'],
            'encloses_conditions': children_by_condition[cid], 'forms_in_body': row['affected_forms'],
            'formsets_with_forms_in_body': row['affected_formsets'], 'option_uses': options_by_condition[cid],
            'form_scopes': form_scopes[cid], 'formset_scopes': formset_scopes[cid],
            'question_links': links, 'matched_questions': [link['question'] for link in matches]
            if args.question or args.varstore or args.role else [],
            'signature': row['signature_id'], 'same_signature': repeated.get(row['signature_id'], []),
            'question_or_rule_refs_to_review': [
                {'kind': kind, 'id': ref, 'catalog_matches': ids}
                for kind, inputs in (('question', source['question_inputs']), ('rule', source['rule_inputs']))
                for ref, ids in inputs.items() if len(ids) != 1
            ],
            'uninterpreted_operators': row['uninterpreted_operators'],
        })
    return rows


def question_matches(link, args):
    if (args.question and link['question'] != args.question) or (args.varstore and link['varstore'] != args.varstore):
        return False
    if args.role and args.role not in link['roles']:
        return False
    if args.field_offset is None:
        return True
    field = link['field']
    return (field is not None and field['unit'] == args.unit and field['offset'] == args.field_offset
            and (args.width is None or field['width'] == args.width))


def number(value):
    try:
        result = int(value, 16 if value.lower().startswith('0x') else 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError('expected a decimal or 0x hexadecimal integer') from exc
    if result < 0:
        raise argparse.ArgumentTypeError('expected a nonnegative integer')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    stops = modes.add_parser('stops', help='join analyzer stops to module identity and function contexts')
    stops.add_argument('--module', help='exact module name or catalog ID, case-insensitive')
    stops.add_argument('--site', help='stable US57 site ID')
    stops.add_argument('--reason')
    stops.add_argument('--rva', type=number)
    stops.add_argument('--entry-rva', type=number, help='match a function entry and retain all contexts at the site')
    ifr = modes.add_parser('ifr', help='join conditions to their questions, fields, forms and options')
    for flag in ('condition', 'question', 'formset', 'form', 'varstore', 'kind', 'operator', 'signature'):
        ifr.add_argument('--' + flag, help='exact catalog identifier or name')
    ifr.add_argument('--role', choices=('expression_input', 'question_scope', 'enclosing_question',
                                        'option_scope', 'body_candidate'))
    ifr.add_argument('--field-offset', type=number)
    ifr.add_argument('--unit', choices=('bytes', 'bits'), default='bytes')
    ifr.add_argument('--width', type=number)
    for mode in (stops, ifr):
        mode.add_argument('--limit', type=number, default=20)
        mode.add_argument('--offset', type=number, default=0, help='skip matching rows for pagination')
    args = parser.parse_args()
    if args.mode == 'stops':
        if not (args.module or args.site or args.reason or args.rva is not None or args.entry_rva is not None):
            stops.error('provide at least one stop selector')
        sources = [DISCOVERY, SETUP / 'modules.json', VARIABLES]
        rows = stop_rows(args)
    else:
        if not any(getattr(args, key) for key in ('condition', 'question', 'formset', 'form', 'varstore',
                                                  'kind', 'operator', 'signature')):
            ifr.error('provide at least one IFR selector')
        if args.field_offset is not None and not args.varstore:
            ifr.error('--field-offset requires a declaration ID with --varstore')
        if args.width is not None and args.field_offset is None:
            ifr.error('--width requires --field-offset')
        sources = [SETUP / (name + '.json') for name in IFR_TABLES]
        rows = ifr_rows(args)
    page = rows[args.offset:args.offset + args.limit]
    print(json.dumps({'mode': args.mode, 'sources': [str(s) for s in sources], 'match_count': len(rows),
                      'offset': args.offset, 'returned': len(page), 'results': page}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

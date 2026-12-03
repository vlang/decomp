"""Evidence-based quality measurements; absent evidence is never a passing score.

Addresses are normalized only here. Reference function aliases count once, body
ranges are half-open, and an incomplete symbol inventory cannot establish false
positives. No aggregate 'parity percentage' is computed.
"""

from collections import Counter
import hashlib
import math
import re
import statistics


MARKERS = re.compile(
    r"__unknown\s*\(|__indirect_jump\s*\(|\bhlt_baddata\s*\("
    r"|WARNING:\s*(?:Bad instruction|Could not recover jumptable|Unable to track spacebase)"
    r"|unimplemented\s*\(", re.I,
)
AUTO_NAME = re.compile(r"\b(?:[vta]\d+|(?:u|i|l|f|d|p|c|b)Var\d+|(?:local|param|tmp)_\w+|sub_[0-9a-fA-F]+)\b")


def address(value):
    if isinstance(value, bool):
        raise ValueError('boolean is not an address')
    result = int(value, 0) if isinstance(value, str) else int(value)
    if result < 0 or result >= 1 << 64:
        raise ValueError(f'address outside unsigned 64-bit range: {value}')
    return result


def entry(row):
    return address(row.get('entry', row.get('address')))


def digest_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def ranges(row):
    """Merge overlapping ranges without inventing a size for unsized symbols."""
    raw = row.get('ranges')
    if raw is None:
        size = row.get('size')
        if not size:
            return None
        raw = [[entry(row), entry(row) + size]]
    if not raw:
        return None
    parsed = []
    for item in raw:
        start, end = (item['start'], item['end']) if isinstance(item, dict) else item
        start, end = address(start), address(end)
        if end <= start:
            raise ValueError('body ranges must have positive length')
        parsed.append((start, end))
    merged = []
    for start, end in sorted(parsed):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def range_size(items):
    return sum(end - start for start, end in items)


def intersection_size(left, right):
    total = i = j = 0
    while i < len(left) and j < len(right):
        total += max(0, min(left[i][1], right[j][1]) - max(left[i][0], right[j][0]))
        if left[i][1] < right[j][1]:
            i += 1
        else:
            j += 1
    return total


def distribution(values):
    values = sorted(float(value) for value in values
                    if value is not None and math.isfinite(float(value)) and float(value) >= 0)
    if not values:
        return {'count': 0, 'median': None, 'p95': None, 'min': None, 'max': None}
    return {'count': len(values), 'median': statistics.median(values),
            'p95': values[max(0, math.ceil(0.95 * len(values)) - 1)],
            'min': values[0], 'max': values[-1]}


def discovery_metrics(reference, observation):
    known = {}
    taken = {entry(row) for row in reference.get('functions', []) if row.get('address_taken')}
    for row in reference.get('functions', []):
        at = entry(row)
        # Retain a sized alias if the first symbol at this address was unsized.
        if at not in known or (ranges(known[at]) is None and ranges(row) is not None):
            known[at] = row
    rows = observation.get('functions', [])
    found = {entry(row): row for row in rows}
    matched = known.keys() & found.keys()
    complete = observation.get('complete') is True
    extras = sorted(found.keys() - known.keys())
    missing = sorted(known.keys() - found.keys())
    boundary = {'compared': 0, 'exact': 0, 'different': 0, 'unmeasured': 0,
                'undercovered_bytes': 0, 'overcovered_bytes': 0, 'differences': [], 'functions': []}
    for at in sorted(matched):
        expected, actual = ranges(known[at]), ranges(found[at])
        if expected is None or actual is None:
            boundary['unmeasured'] += 1
            continue
        boundary['compared'] += 1
        common = intersection_size(expected, actual)
        under, over = range_size(expected) - common, range_size(actual) - common
        boundary['undercovered_bytes'] += under
        boundary['overcovered_bytes'] += over
        boundary['exact' if not under and not over else 'different'] += 1
        boundary['functions'].append({'address': hex(at), 'missing_bytes': under, 'extra_bytes': over})
        if under or over:
            boundary['differences'].append({'address': hex(at), 'name': known[at].get('name'),
                                            'missing_bytes': under, 'extra_bytes': over})
    return {
        'status': 'measured' if complete and known else 'partial' if known else 'unmeasured',
        'reference_source': reference.get('source'),
        'reference_complete': reference.get('complete') is True,
        'discovery_complete': complete,
        'reference_functions': len(known), 'discovered_functions': len(found),
        'duplicate_entries': len(rows) - len(found), 'matched': len(matched),
        'missed': len(missing) if complete else None, 'not_observed': len(missing),
        'missing_entries': [hex(at) for at in missing],
        'unmatched_discovered': len(extras), 'unmatched_entries': [hex(at) for at in extras],
        'false_positives': len(extras) if reference.get('complete') is True and complete else None,
        'recall': len(matched) / len(known) if known else None,
        'precision': len(matched) / len(found) if found and complete and reference.get('complete') is True else None,
        'address_taken': {'expected': len(taken), 'matched': len(taken & found.keys()),
                          'missed': len(taken - found.keys()) if complete else None},
        'boundaries': boundary,
    }


def readability(text):
    # These are transparent lexical indicators, not readability judgments.
    cleaned = re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"', ' ', text, flags=re.S)
    tokens = re.findall(r'\b[A-Za-z_]\w*\b|\d+|[^\s]', cleaned)
    casts = re.findall(
        r'\(\s*(?:(?:const|unsigned|signed|struct)\s+)*'
        r'(?:u?int(?:8|16|32|64)_t|int|long|short|char|void|float|double|undefined[1248]|uint|ulong)'
        r'\s*\**\s*\)', cleaned)
    return {'lines': len([line for line in cleaned.splitlines() if line.strip()]),
            'tokens': len(tokens), 'gotos': len(re.findall(r'\bgoto\b', cleaned)),
            'loops': len(re.findall(r'\b(?:for|while|do)\b', cleaned)),
            'switches': len(re.findall(r'\bswitch\b', cleaned)),
            'casts': len(casts), 'automatic_identifiers': len(set(AUTO_NAME.findall(cleaned))),
            'labels': len(re.findall(r'^\s*[A-Za-z_]\w*\s*:\s*(?!:)', cleaned, flags=re.M))}


def canonical_type(value, *, long_bits=64):
    """Normalize spelling, not information: undefined8 never becomes uint64_t."""
    value = re.sub(r'\b(?:const|volatile|restrict|__restrict)\b', '', str(value or '')).strip()
    value = re.sub(r'\s+', ' ', value)
    value = re.sub(r'\s*\*\s*', '*', value)
    aliases = {
        'unsigned char': 'u8', 'uint8_t': 'u8', 'uchar': 'u8', 'byte': 'u8',
        'signed char': 'i8', 'int8_t': 'i8', 'char': 'char',
        'unsigned short': 'u16', 'unsigned short int': 'u16', 'ushort': 'u16', 'uint16_t': 'u16',
        'short': 'i16', 'short int': 'i16', 'int16_t': 'i16',
        'unsigned': 'u32', 'unsigned int': 'u32', 'uint': 'u32', 'uint32_t': 'u32',
        'int': 'i32', 'signed': 'i32', 'signed int': 'i32', 'int32_t': 'i32',
        'unsigned long': f'u{long_bits}', 'unsigned long int': f'u{long_bits}', 'ulong': f'u{long_bits}',
        'long': f'i{long_bits}', 'long int': f'i{long_bits}', 'signed long': f'i{long_bits}',
        'unsigned long long': 'u64', 'unsigned long long int': 'u64', 'ulonglong': 'u64', 'uint64_t': 'u64',
        'long long': 'i64', 'long long int': 'i64', 'longlong': 'i64', 'int64_t': 'i64',
        'size_t': 'u64', 'uintptr_t': 'u64', 'intptr_t': 'i64', 'float': 'f32', 'double': 'f64',
    }
    base = value.rstrip('*')
    return aliases.get(base, base) + value[len(base):]


def type_metrics(reference_functions, functions, *, long_bits=64):
    result = {'functions_expected': 0, 'functions_measured': 0, 'functions_unavailable': 0,
              'parameter_counts_equal': 0, 'types_expected': 0, 'types_equal': 0,
              'types_missing': 0, 'stack_variables_expected': 0, 'stack_variables_matched': 0,
              'stack_variables_unavailable': 0,
              'details': [], 'limits': 'Source spelling/width/pointer comparisons; no inferred equivalence of aggregate layouts.'}
    for ref in reference_functions:
        body = functions.get(hex(entry(ref)), {})
        expected_slots = ref.get('stack_variables', [])
        slots = body.get('frame_slots')
        result['stack_variables_expected'] += len(expected_slots)
        if slots is None:
            result['stack_variables_unavailable'] += len(expected_slots)
        else:
            for slot in expected_slots:
                # Every supplied field is evidence. An unsupported field cannot
                # silently match an unrelated variable merely by its offset.
                def matches(candidate):
                    for key, value in slot.items():
                        actual_value = candidate.get(key)
                        if key == 'type':
                            if actual_value is None or canonical_type(actual_value, long_bits=long_bits) != canonical_type(value, long_bits=long_bits):
                                return False
                        elif key == 'offset' and actual_value is not None:
                            try:
                                if int(str(actual_value), 0) != int(str(value), 0):
                                    return False
                            except ValueError:
                                return False
                        elif actual_value != value:
                            return False
                    return bool(slot)
                result['stack_variables_matched'] += any(matches(candidate) for candidate in slots)
        expectation = ref.get('expected_signature')
        if expectation is None:
            continue
        result['functions_expected'] += 1
        actual = functions.get(hex(entry(ref)), {}).get('signature') or {}
        if not isinstance(actual, dict):
            actual = {}
        parameters = expectation.get('parameters', expectation.get('params', []))
        types = [item.get('type') if isinstance(item, dict) else item for item in parameters]
        return_type = expectation.get('return_type', expectation.get('result'))
        if isinstance(return_type, dict):
            return_type = return_type.get('type')
        expected_types = types + ([return_type] if return_type is not None else [])
        result['types_expected'] += len(expected_types)
        if not actual or 'params' not in actual:
            result['functions_unavailable'] += 1
            result['types_missing'] += len(expected_types)
            continue
        result['functions_measured'] += 1
        actual_params = [item.get('type', '') if isinstance(item, dict) else item for item in actual['params']]
        actual_return = actual.get('result') or {}
        actual_return = actual_return.get('type') if isinstance(actual_return, dict) else actual_return
        pairs = [(expected, actual_params[i] if i < len(actual_params) else None)
                 for i, expected in enumerate(types)]
        if return_type is not None:
            pairs.append((return_type, actual_return))
        equal = sum(a is not None and canonical_type(a, long_bits=long_bits) == canonical_type(e, long_bits=long_bits)
                    for e, a in pairs)
        result['types_equal'] += equal
        result['types_missing'] += sum(a is None for _, a in pairs)
        result['parameter_counts_equal'] += len(actual_params) == len(types)
        result['details'].append({'address': hex(entry(ref)), 'name': ref.get('name'),
                                  'expected': expectation, 'actual': actual, 'types_equal': equal})
    result['status'] = 'measured' if result['functions_measured'] else 'unmeasured'
    return result


def edge_set(graph):
    # Compare block connectivity independently of each tool's naming of edge kinds.
    return {(address(item['from']), address(item['to'])) for item in graph.get('edges', [])
            if item.get('from') is not None and item.get('to') is not None}


def normalized_edges(graph, expected):
    """Ignore harmless listing block splits, retaining all machine transfers.

    A tool can put an indirect jump in its own block even when the reference
    includes its preceding address calculation. Contract only a fallthrough
    edge with one successor, one predecessor, and no reference anchor at the
    removed block. Branches, loops, externally entered blocks, and reference
    targets cannot disappear under this normalization.
    """
    anchors = {value for pair in edge_set(expected) for value in pair}
    blocks = {entry(row) for row in graph.get('blocks', [])}
    edges = [(address(row['from']), address(row['to']), row.get('kind'))
             for row in graph.get('edges', []) if row.get('from') is not None and row.get('to') is not None]
    collapsed = []
    while True:
        contraction = None
        for a, b, kind in edges:
            if kind != 'fallthrough' or a == b or a not in blocks or b not in blocks or b in anchors:
                continue
            if {target for source, target, _ in edges if source == a} != {b}:
                continue
            if {source for source, target, _ in edges if target == b} != {a}:
                continue
            # Do not contract a duplicate fallthrough that accompanies a
            # meaningful transfer with the same target.
            if any(k != 'fallthrough' for source, target, k in edges if source == a and target == b):
                continue
            contraction = a, b
            break
        if contraction is None:
            break
        a, b = contraction
        edges = [(a if source == b else source, target, kind)
                 for source, target, kind in edges if not (source == a and target == b)]
        blocks.remove(b)
        collapsed.append({'from': hex(b), 'into': hex(a)})
    return {(source, target) for source, target, _ in edges}, collapsed


def control_flow_metrics(reference_functions, functions):
    totals = {'functions_expected': 0, 'functions_measured': 0, 'functions_unavailable': 0,
              'edges_expected': 0, 'edges_matched': 0, 'edges_missing': 0,
              'edges_extra': 0, 'unresolved_blocks': 0, 'edge_kinds': {}, 'details': []}
    kinds = Counter()
    for body in functions.values():
        graph = body.get('cfg') or {}
        totals['unresolved_blocks'] += sum(bool(block.get('unresolved')) for block in graph.get('blocks', []))
        kinds.update(edge.get('kind', 'unknown') for edge in graph.get('edges', []))
    for ref in reference_functions:
        expected = ref.get('cfg')
        if not expected:
            continue
        totals['functions_expected'] += 1
        expected_edges = edge_set(expected)
        totals['edges_expected'] += len(expected_edges)
        body = functions.get(hex(entry(ref)), {})
        actual = body.get('cfg')
        unavailable = ('failed', 'skipped', 'timeout', 'truncated', 'incomplete')
        if actual is None or body.get('cfg_status') in unavailable or actual.get('status') in unavailable:
            totals['functions_unavailable'] += 1
            continue
        totals['functions_measured'] += 1
        actual_edges, collapsed = normalized_edges(actual, expected)
        matched, missed = expected_edges & actual_edges, expected_edges - actual_edges
        extra = actual_edges - expected_edges if expected.get('complete') is True else set()
        totals['edges_matched'] += len(matched)
        totals['edges_missing'] += len(missed)
        totals['edges_extra'] += len(extra)
        totals['details'].append({'address': hex(entry(ref)), 'name': ref.get('name'),
                                  'source': expected.get('source'), 'reference_complete': expected.get('complete') is True,
                                  'contracted_fallthrough_blocks': collapsed,
                                  'missing': [[hex(a), hex(b)] for a, b in sorted(missed)],
                                  'extra': [[hex(a), hex(b)] for a, b in sorted(extra)]})
    totals['edge_kinds'] = dict(sorted(kinds.items()))
    totals['status'] = 'measured' if totals['functions_measured'] else 'unmeasured'
    totals['normalization'] = 'contract unreferenced single-entry/single-successor fallthrough block splits'
    return totals


def instruction_metrics(functions):
    unique = {}
    for body in functions.values():
        instructions = body.get('instructions', [])
        if isinstance(instructions, dict):
            instructions = instructions.get('items', instructions.get('instructions', []))
        for ins in instructions:
            key = hex(entry(ins))
            if key not in unique:
                unique[key] = dict(ins)
            else:
                # Shared instruction sites keep the union of observed effects.
                old = unique[key]
                if ins.get('unknown', ins.get('unsupported')) is True:
                    old['unknown'] = True
                if ins.get('opaque_operations'):
                    old['opaque_operations'] = ins['opaque_operations']
    forms = {}
    for ins in unique.values():
        form = ins.get('form') or ins.get('mnemonic') or ins.get('text', '').split(' ', 1)[0] or 'unidentified'
        if not isinstance(form, str):
            form = str(form)
        row = forms.setdefault(form, {'form': form, 'count': 0, 'unknown': 0, 'opaque': 0, 'unclassified': 0, 'examples': []})
        row['count'] += 1
        unknown = ins.get('unknown', ins.get('unsupported'))
        row['unknown'] += unknown is True
        row['opaque'] += bool(ins.get('opaque_operations'))
        row['unclassified'] += unknown is None
        if unknown and len(row['examples']) < 8:
            row['examples'].append({'address': hex(entry(ins)), 'bytes': ins.get('bytes'), 'text': ins.get('text')})
    effects = [body['unknown_effects'] for body in functions.values()
               if isinstance(body.get('unknown_effects'), int)]
    return {'status': 'measured' if unique else 'unmeasured',
            'instruction_sites': len(unique), 'unknown_sites': sum(row['unknown'] for row in forms.values()),
            'opaque_sites': sum(row['opaque'] for row in forms.values()),
            'unclassified_sites': sum(row['unclassified'] for row in forms.values()),
            'reported_unknown_effects': sum(effects) if effects else None,
            'functions_with_effect_counts': len(effects),
            'forms': sorted(forms.values(), key=lambda row: (-row['unknown'], -row['count'], row['form'])),
            'limits': 'Static instruction occurrences in exported functions; decoding or absence of markers does not validate semantics.'}


def review_metrics(case, tool, functions, reviews):
    accepted, rejected = [], []
    for review in reviews:
        if review.get('case_id') != case['id'] or review.get('tool') != tool:
            continue
        at = hex(address(review['address']))
        text = functions.get(at, {}).get('text', '')
        if not text.strip() or review.get('binary_sha256') != case['sha256'] or review.get('text_sha256') != digest_text(text):
            rejected.append({'address': at, 'reason': 'review is not bound to this binary and exact pseudocode'})
            continue
        ratings = review.get('ratings') or {}
        if not ratings and review.get('corrections_needed') is None:
            continue  # An unfilled template is not human evidence.
        if not review.get('reviewer') or not review.get('reviewed_at'):
            raise ValueError('completed reviews require reviewer and reviewed_at')
        if any(isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 5 for value in ratings.values()):
            raise ValueError('human ratings must be integers from 1 to 5')
        corrections = review.get('corrections_needed')
        if corrections is not None and (isinstance(corrections, bool) or not isinstance(corrections, int) or corrections < 0):
            raise ValueError('corrections_needed must be a nonnegative integer')
        accepted.append(review)
    return {'status': 'reviewed' if accepted else 'unreviewed', 'reviews': accepted, 'stale_reviews': rejected}


def score(case, observation, behavior, reviews=()):
    functions = {hex(address(key)): value for key, value in observation.get('functions', {}).items()}
    refs = case.get('reference', {}).get('functions', [])
    selected = {entry(ref): ref for ref in refs if ref.get('selected', True)}
    statuses, lexical, outcomes = Counter(), [], []
    for at, ref in sorted(selected.items()):
        body = functions.get(hex(at), {})
        status = body.get('status', 'missing')
        text = body.get('text', '')
        if status == 'ok' and body.get('truncated'):
            status = 'truncated'
        if status == 'ok' and not text.strip():
            status = 'empty'
        if status == 'ok' and (MARKERS.search(text) or body.get('unknown_effects', 0) or body.get('opaque_effects', 0)):
            status = 'marked'
        statuses[status] += 1
        outcomes.append({'address': hex(at), 'name': ref.get('name'), 'status': status})
        if text.strip():
            lexical.append({'address': hex(at), 'name': ref.get('name'),
                            'text_sha256': digest_text(text), **readability(text)})
    warm = observation.get('timing', {}).get('warm_decompile_seconds', [])
    if isinstance(warm, dict):
        warm = list(warm.values())
    if warm and isinstance(warm[0], dict):
        warm = [row.get('seconds', row.get('wall_seconds')) for row in warm]
    return {
        'discovery': discovery_metrics(case.get('reference', {}), observation.get('discovery', {})),
        'decompilation': {'selected': len(selected), 'statuses': dict(sorted(statuses.items())),
                          'responses': statuses['ok'] + statuses['marked'], 'unmarked': statuses['ok'],
                          'marked': statuses['marked'], 'missing_or_failed': len(selected) - statuses['ok'] - statuses['marked'],
                          'functions': outcomes},
        'instruction_semantics': instruction_metrics(functions),
        'behavior': behavior,
        'control_flow': control_flow_metrics(refs, functions),
        'types': type_metrics(refs, functions, long_bits=32 if case.get('format') == 'pe' else 64),
        'readability': {'status': 'indicators_only', 'functions': lexical,
                        'human': review_metrics(case, observation.get('tool'), functions, reviews)},
        'scale': {'cold_workflow_seconds': observation.get('timing', {}).get('wall_seconds'),
                  'discovery_seconds': observation.get('timing', {}).get('discovery_seconds'),
                  'warm_decompile_seconds': distribution(warm), 'memory': observation.get('memory', {}),
                  'edit': observation.get('edit', {'status': 'skipped', 'reason': 'edit workload not requested'})},
    }


def compare_baseline(current, baseline):
    """Only compare quality on identical inputs and the same sampling/settings."""
    prior = {(row['case_id'], row['tool']): row for row in baseline.get('results', [])}
    regressions, incomparable = [], []
    compared = 0
    if current.get('measurement_contract') != baseline.get('measurement_contract'):
        return {'status': 'incomparable', 'compared': 0, 'regressions': [],
                'incomparable': [{'reason': 'measurement contract or sampling settings changed'}]}
    current_keys = {(row['case_id'], row['tool']) for row in current.get('results', [])}
    for case_id, tool in sorted(prior.keys() - current_keys):
        regressions.append({'case_id': case_id, 'tool': tool, 'metric': 'measurement_present', 'before': True, 'after': False})
    for row in current.get('results', []):
        old = prior.get((row['case_id'], row['tool']))
        reason = ('case/tool absent from baseline' if old is None else
                  'binary/reference identity is unpinned' if not all(
                      re.fullmatch(r'[0-9a-fA-F]{64}', str(item.get(key, '')))
                      for item in (row, old) for key in ('binary_sha256', 'reference_sha256')) else
                  'binary or reference changed' if (row.get('binary_sha256'), row.get('reference_sha256')) !=
                  (old.get('binary_sha256'), old.get('reference_sha256')) else None)
        if reason:
            incomparable.append({'case_id': row['case_id'], 'tool': row['tool'], 'reason': reason})
            continue
        compared += 1
        now_score, old_score = row['metrics'], old['metrics']
        probes = [
            ('discovery', 'matched', False), ('discovery', 'false_positives', True),
            ('decompilation', 'unmarked', False), ('decompilation', 'marked', True),
            ('decompilation', 'missing_or_failed', True),
            ('instruction_semantics', 'unknown_sites', True),
            ('instruction_semantics', 'instruction_sites', False),
            ('instruction_semantics', 'opaque_sites', True),
            ('instruction_semantics', 'unclassified_sites', True),
            ('control_flow', 'edges_missing', True), ('control_flow', 'edges_extra', True),
            ('control_flow', 'functions_unavailable', True), ('types', 'types_equal', False),
            ('types', 'functions_measured', False), ('types', 'stack_variables_matched', False),
        ]
        for group, key, increases_bad in probes:
            now, before = now_score.get(group, {}).get(key), old_score.get(group, {}).get(key)
            if before is None:
                continue
            if now is None or (now > before if increases_bad else now < before):
                regressions.append({'case_id': row['case_id'], 'tool': row['tool'],
                                    'metric': f'{group}.{key}', 'before': before, 'after': now})
        for key, increases_bad in [('matched_samples', False), ('executed_samples', False),
                                   ('mismatched_samples', True), ('skipped_samples', True),
                                   ('execution_failed_samples', True), ('failed_functions', True)]:
            now = now_score.get('behavior', {}).get('totals', {}).get(key)
            before = old_score.get('behavior', {}).get('totals', {}).get(key)
            if before is not None and (now is None or (now > before if increases_bad else now < before)):
                regressions.append({'case_id': row['case_id'], 'tool': row['tool'],
                                    'metric': f'behavior.{key}', 'before': before, 'after': now})
        # A gain in one function must not conceal a regression in another.
        # Keep addresses bound to the same independently pinned input/reference.
        def record(metric, before, after, at=None):
            item = {'case_id': row['case_id'], 'tool': row['tool'], 'metric': metric,
                    'before': before, 'after': after}
            if at is not None:
                item['address'] = at
            regressions.append(item)

        new_missing = set(now_score.get('discovery', {}).get('missing_entries', [])) - set(
            old_score.get('discovery', {}).get('missing_entries', []))
        for at in sorted(new_missing):
            record('discovery.function_observed', True, False, at)

        def indexed(group, key):
            return ({item['address']: item for item in score.get(group, {}).get(key, [])}
                    for score in (old_score, now_score))

        old_functions, now_functions = indexed('decompilation', 'functions')
        for at, previous in old_functions.items():
            before, after = previous['status'], now_functions.get(at, {}).get('status', 'missing')
            if (before == 'ok' and after != 'ok') or (before == 'marked' and after not in {'ok', 'marked'}):
                record('decompilation.function_status', before, after, at)

        old_types, now_types = indexed('types', 'details')
        for at, previous in old_types.items():
            before, after = previous['types_equal'], now_types.get(at, {}).get('types_equal')
            if after is None or after < before:
                record('types.function_types_equal', before, after, at)

        old_cfg, now_cfg = indexed('control_flow', 'details')
        for at, previous in old_cfg.items():
            current_graph = now_cfg.get(at)
            if current_graph is None:
                record('control_flow.function_measured', True, False, at)
                continue
            for kind in ('missing', 'extra'):
                before = {tuple(edge) for edge in previous[kind]}
                after = {tuple(edge) for edge in current_graph[kind]}
                if after - before:
                    record(f'control_flow.function_{kind}_edges', sorted(before), sorted(after), at)

        old_bounds, now_bounds = ({item['address']: item for item in score.get('discovery', {}).get(
            'boundaries', {}).get('functions', [])} for score in (old_score, now_score))
        for at, previous in old_bounds.items():
            current_bounds = now_bounds.get(at)
            if current_bounds is None:
                record('discovery.function_boundary_measured', True, False, at)
                continue
            for kind in ('missing_bytes', 'extra_bytes'):
                if current_bounds[kind] > previous[kind]:
                    record(f'discovery.function_boundary_{kind}', previous[kind], current_bounds[kind], at)
    return {'status': 'regressed' if regressions else 'incomplete' if incomparable else 'unchanged_or_improved',
            'compared': compared, 'regressions': regressions, 'incomparable': incomparable}

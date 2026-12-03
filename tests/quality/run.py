#!/usr/bin/env python3
"""Reproducible, multidimensional Decomp/Ghidra quality comparison.

By default this records defects rather than treating pseudocode as a pass.
Use the explicit --require-* and --fail-on-* gates for CI acceptance policies.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

import adapters
import behavior
import corpus
import flow
import metrics


ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = 1


def write_json(path, value):
    adapters.write_json(path, value)


def json_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def executable(value):
    if not value:
        return None
    found = shutil.which(str(value))
    return str(Path(found).resolve()) if found else None


def git_metadata():
    def read(*args):
        result = subprocess.run(['git', *args], cwd=ROOT, capture_output=True, text=True, timeout=10)
        return result.stdout.strip() if result.returncode == 0 else None
    try:
        diff = read('diff', 'HEAD', '--')
        return {'revision': read('rev-parse', 'HEAD'), 'status': read('status', '--porcelain'),
                'tracked_diff_sha256': metrics.digest_text(diff) if diff else None}
    except (OSError, subprocess.TimeoutExpired):
        return {'revision': None, 'status': 'git metadata unavailable'}


def environment(tool_paths):
    files = sorted(Path(__file__).parent.glob('*.py')) + sorted(Path(__file__).parent.glob('*.java'))
    tool_info = {}
    for name, path in tool_paths.items():
        tool_info[name] = {'path': path, 'available': path is not None,
                           'executable_sha256': corpus.sha256(Path(path)) if path else None}
    return {'host': {'system': platform.system(), 'release': platform.release(),
                     'machine': platform.machine(), 'python': sys.version, 'cpu_count': os.cpu_count()},
            'git': git_metadata(), 'tools': tool_info,
            'harness_sha256': {str(path.relative_to(ROOT)): corpus.sha256(path) for path in files}}


def skipped_observation(tool, reason):
    return {'tool': tool, 'status': 'skipped', 'reason': reason, 'functions': {},
            'discovery': {'status': 'skipped', 'complete': False, 'functions': [], 'reason': reason},
            'timing': {}, 'memory': {'status': 'unavailable', 'reason': reason}}


def selected_entries(case):
    return sorted({metrics.entry(row) for row in case['reference']['functions'] if row.get('selected', True)})


def summarize_repeats(runs):
    # Never add repeated copies of the same deterministic samples to the headline
    # behavioral denominator. Retain every raw run and report instability.
    signatures = []
    for run in runs:
        score = run['metrics']
        signatures.append({'workflow_status': run['status'], 'behavior': score['behavior']['totals'],
                           **{key: score[key] for key in ['discovery', 'decompilation', 'instruction_semantics', 'control_flow', 'types']}})
    return {'count': len(runs), 'quality_stable': all(row == signatures[0] for row in signatures[1:]),
            'cold_workflow_seconds': metrics.distribution(run['metrics']['scale']['cold_workflow_seconds'] for run in runs),
            'discovery_seconds': metrics.distribution(run['metrics']['scale']['discovery_seconds'] for run in runs),
            'peak_rss_bytes': metrics.distribution(run['metrics']['scale']['memory'].get('peak_rss_bytes') for run in runs),
            'behavior_statuses': [run['metrics']['behavior']['status'] for run in runs],
            'headline_policy': 'first run quality/sample counts; timings aggregate fresh-process repeats'}


def make_review_template(report, limit=24):
    rows = []
    for result in report['results']:
        case = next(case for case in report['corpus']['cases'] if case['id'] == result['case_id'])
        names = {hex(metrics.entry(row)): row for row in case['reference']['functions']}
        candidates = result['metrics']['readability']['functions']
        # Prefer difficult examples, with a stable ordering unrelated to which
        # tool appears to have the better output.
        candidates = sorted(candidates, key=lambda row: (
            not bool(set(names.get(row['address'], {}).get('tags', [])) &
                     {'switch', 'irreducible', 'irreducible-flow', 'exceptions', 'structure', 'structures', 'loop', 'loops', 'indirect-call'}),
            row['address']))
        for row in candidates[:3]:
            rows.append({'case_id': case['id'], 'tool': result['tool'], 'address': row['address'],
                         'name': row.get('name'), 'binary_sha256': case['sha256'],
                         'text_sha256': row['text_sha256'], 'reviewer': '', 'reviewed_at': '',
                         'ratings': {}, 'corrections_needed': None, 'notes': ''})
    return {'schema_version': 1,
            'rubric': {'ratings': 'Use integers 1 (poor) to 5 (good) for structure, names, and clarity.',
                       'corrections_needed': 'Record actual analyst corrections needed; null means unmeasured.',
                       'binding': 'Reviews apply only to the exact binary and pseudocode hashes.',
                       'comparison': 'Review the same function in both tools; source and raw artifacts are retained.'},
            'reviews': rows[:limit]}


def fmt(value, digits=3):
    return 'unmeasured' if value is None else f'{value:.{digits}f}'


def scorecard(report):
    lines = ['# Decompiler quality scorecard', '',
             f"Run: `{report['created_at']}` · revision `{report['environment']['git'].get('revision') or 'unknown'}`", '',
             '**This report does not compute a parity percentage.** Discovery, emitted responses, independent execution, '
             'and human review have different denominators.', '',
             f"Corpus: {len(report['corpus']['cases'])} built inputs; {len(report['corpus'].get('skipped', []))} "
             f"unavailable build configurations; {len(report['corpus'].get('failures', []))} build failures.", '',
             '| Input | Tool | Discovery matched / known | False entries | Unmarked / selected | Marked | Behavior matched / planned | Unexecuted samples |',
             '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for result in report['results']:
        m = result['metrics']
        d, p, b = m['discovery'], m['decompilation'], m['behavior']['totals']
        false = 'unmeasured' if d['false_positives'] is None else d['false_positives']
        lines.append(f"| {result['case_id']} | {result['tool']} ({result['status']}) | {d['matched']}/{d['reference_functions']} | "
                     f"{false} | {p['unmarked']}/{p['selected']} | {p['marked']} | "
                     f"{b['matched_samples']}/{b['planned_samples']} | {b['skipped_samples']} |")
    lines += ['', '## Control flow, types, and scale', '',
              '| Input / tool | CFG edges matched / known | CFG extra / missing | Types equal / expected | Cold median (s) | Warm median (s) | Sampled peak RSS (MiB) |',
              '| --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for result in report['results']:
        m = result['metrics']
        cfg, types, scale = m['control_flow'], m['types'], m['scale']
        rss = result['repeats']['peak_rss_bytes']['max']
        lines.append(f"| {result['case_id']} / {result['tool']} | "
                     f"{cfg['edges_matched']}/{cfg['edges_expected']} | {cfg['edges_extra']}/{cfg['edges_missing']} | "
                     f"{types['types_equal']}/{types['types_expected']} | {fmt(result['repeats']['cold_workflow_seconds']['median'])} | "
                     f"{fmt(scale['warm_decompile_seconds']['median'])} | {fmt(rss / 1048576 if rss is not None else None, 1)} |")
    lines += ['', '## Unknown effects and skipped evidence', '']
    for result in report['results']:
        m = result['metrics']
        ins, b = m['instruction_semantics'], m['behavior']['totals']
        reasons = Counter(row.get('reason', row['status']) for row in m['behavior']['functions']
                          if row['status'] not in ('passed', 'unmeasured'))
        lines.append(f"- **{result['case_id']} / {result['tool']}**: {ins['instruction_sites']} observed instruction sites, "
                     f"{ins['unknown_sites']} unknown, {ins.get('opaque_sites', 0)} opaque, {ins['unclassified_sites']} unclassified; "
                     f"{b['executed_samples']} executed samples, {b.get('mismatched_samples', 0)} mismatches; "
                     f"behavior statuses `{json.dumps(b['statuses'], sort_keys=True)}`.")
        if result.get('reason'):
            lines.append(f"  Tool: {result['reason']}")
        if reasons:
            lines.append('  Reasons: ' + '; '.join(f'{reason} ({count})' for reason, count in sorted(reasons.items())))
    lines += ['', '## Qualifications', '',
              '- Compiler symbol inventories are partial truth: unmatched discovered entries are not automatically false functions.',
              '- Hand-authored flow fixtures provide complete function inventories and independently specified block edges.',
              '- Boundary comparisons measure byte ranges, including any holes; source prototypes measure types only where supplied.',
              '- Instruction counts are static occurrences in exported functions; supported decoding is not a semantic proof.',
              '- Behavioral checks compare separately compiled original source and emitted C. Skipped effects and compilation failures remain in the planned denominator.',
              '- Source/emitted-C checks currently cover six C functions; C++/aggregate behavior and unlisted observables remain unmeasured.',
              '- Cold timing includes each tool’s startup, analysis, and all export requests. Ghidra also creates/deletes a project. Warm timing is a repeated request in the same session.',
              '- RSS is a sampled process-group high-water mark on supported hosts. Latencies are descriptive and are not gated across different hosts.',
              '- Lexical readability indicators are not a human readability score. Complete review-template.json to supply hash-bound reviews.',
              '- Headline counts use the first fresh-process run; all repeats remain in raw artifacts and changed results are flagged.', '']
    unstable = [f"{row['case_id']}/{row['tool']}" for row in report['results'] if not row['repeats']['quality_stable']]
    if unstable:
        lines += ['**Unstable repeated quality results:** ' + ', '.join(unstable), '']
    if report.get('baseline'):
        lines += ['## Baseline comparison', '', f"Status: **{report['baseline']['status']}**. "
                  f"Compared {report['baseline']['compared']} case/tool pairs; "
                  f"{len(report['baseline']['regressions'])} regressions; "
                  f"{len(report['baseline']['incomparable'])} incomparable rows.", '']
    if report.get('gates'):
        lines += ['## Acceptance gates', ''] + [f"- {gate['name']}: **{'PASS' if gate['passed'] else 'FAIL'}** — {gate['reason']}" for gate in report['gates']] + ['']
    if report['corpus'].get('skipped') or report['corpus'].get('failures'):
        lines += ['## Build omissions', '']
        for row in report['corpus'].get('skipped', []) + report['corpus'].get('failures', []):
            lines.append(f"- `{row['id']}`: {row.get('status', 'failed')} — {row.get('reason', row.get('error', 'see corpus.json'))}")
    return '\n'.join(lines) + '\n'


def acceptance_gates(args, report):
    gates = []
    def add(name, passed, reason):
        gates.append({'name': name, 'passed': bool(passed), 'reason': reason})
    if args.require_decomp or args.require_comparison:
        tools = ['decomp', 'ghidra'] if args.require_comparison else ['decomp']
        expected = {(case['id'], tool) for case in report['corpus']['cases'] for tool in tools}
        observed = {(row['case_id'], row['tool']) for row in report['results']}
        bad = [f"{row['case_id']}/{row['tool']}" for row in report['results'] if row['tool'] in tools and
               (row['status'] != 'ok' or not row['metrics']['discovery']['discovery_complete'] or
                any(run['status'] != 'ok' or not run.get('discovery_complete', True) for run in row.get('runs', [])))]
        bad += [f'{case}/{tool} (missing)' for case, tool in sorted(expected - observed)]
        add('required tool workflows', bool(report['results']) and not bad, ', '.join(bad) or 'all required tool discovery/export workflows completed')
    if args.require_full_matrix:
        omissions = len(report['corpus'].get('skipped', [])) + len(report['corpus'].get('failures', []))
        add('requested build matrix', not omissions, f'{omissions} skipped/failed builds')
    if args.fail_on_behavior_failure:
        failures = sum(max([row['metrics']['behavior']['totals'].get('failed_functions', 0)] +
                           [run.get('behavior_totals', {}).get('failed_functions', 0) for run in row.get('runs', [])])
                       for row in report['results'])
        add('independent behavior', not failures, f'{failures} functions with compilation, execution, or comparison failures')
    if args.require_complete_behavior:
        totals = [run.get('behavior_totals', row['metrics']['behavior']['totals'])
                  for row in report['results'] for run in row.get('runs', [{}])]
        planned = sum(row['planned_samples'] for row in totals)
        matched = sum(row['matched_samples'] for row in totals)
        add('complete planned behavior', planned > 0 and matched == planned, f'{matched}/{planned} planned samples matched')
    if args.fail_on_regression:
        baseline = report['baseline']
        add('comparable baseline without regressions', baseline['status'] == 'unchanged_or_improved' and baseline['compared'] > 0,
            f"{len(baseline['regressions'])} regressions; {len(baseline['incomparable'])} incomparable rows")
        unstable = [f"{row['case_id']}/{row['tool']}" for row in report['results'] if not row['repeats']['quality_stable']]
        add('repeatable quality evidence', not unstable, ', '.join(unstable) or 'all fresh-process repeats agree')
    return gates


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--decomp', default=str(ROOT / 'bin' / 'decomp'))
    p.add_argument('--tool', action='append', choices=('decomp', 'ghidra'),
                   help='tool to measure; repeatable; defaults to both (including unavailable-tool rows)')
    p.add_argument('--ghidra', default=os.environ.get('GHIDRA_HEADLESS') or
                   (str(Path(os.environ['GHIDRA_HOME']) / 'support' / 'analyzeHeadless') if os.environ.get('GHIDRA_HOME') else None))
    p.add_argument('--profile', choices=('quick', 'full'), default='quick')
    p.add_argument('--manifest', action='append', type=Path, help='hash-bound external corpus; replaces built-in corpus')
    p.add_argument('--case', action='append', default=[], help='include case IDs matching a shell glob; repeatable')
    p.add_argument('--out', type=Path, default=ROOT / 'build' / 'quality')
    p.add_argument('--repeats', type=int, default=1)
    p.add_argument('--samples', type=int, default=256)
    p.add_argument('--seed', type=lambda value: int(value, 0), default=behavior.DEFAULT_SEED)
    p.add_argument('--cc', default=os.environ.get('CC', 'cc'), help='native compiler for independent source/emitted-C execution')
    p.add_argument('--timeout', type=float, default=240)
    p.add_argument('--function-timeout', type=float, default=30)
    p.add_argument('--max-functions', type=int, help='bound exported functions; omitted entries remain explicit skips')
    p.add_argument('--measure-edits', action='store_true', help='time a presentation edit in a disposable copied Decomp project')
    p.add_argument('--reviews', type=Path, help='completed hash-bound human review JSON')
    p.add_argument('--baseline', type=Path, help='previous report.json using identical binaries/reference/settings')
    p.add_argument('--build-only', action='store_true')
    p.add_argument('--require-decomp', action='store_true')
    p.add_argument('--require-comparison', action='store_true')
    p.add_argument('--require-full-matrix', action='store_true')
    p.add_argument('--fail-on-behavior-failure', action='store_true')
    p.add_argument('--require-complete-behavior', action='store_true')
    p.add_argument('--fail-on-regression', action='store_true')
    return p


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    if args.repeats < 1 or args.samples < 1 or args.timeout <= 0 or args.function_timeout <= 0:
        p.error('repeats, samples, and timeouts must be positive')
    if args.max_functions is not None and args.max_functions < 1:
        p.error('max-functions must be positive')
    if not 0 <= args.seed < 1 << 64:
        p.error('seed must be an unsigned 64-bit integer')
    if args.fail_on_regression and not args.baseline:
        p.error('--fail-on-regression requires --baseline')
    selected_tools = list(dict.fromkeys(args.tool or ['decomp', 'ghidra']))
    if args.require_comparison and set(selected_tools) != {'decomp', 'ghidra'}:
        p.error('--require-comparison requires both tools')
    if args.require_decomp and 'decomp' not in selected_tools:
        p.error('--require-decomp requires --tool decomp')
    args.out = args.out.resolve()
    if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
        p.error('--out must be a new or empty directory; raw evidence is never overwritten')
    args.out.mkdir(parents=True, exist_ok=True)
    try:
        if args.manifest:
            corpus_report = {'schema_version': 1, 'profile': 'external', 'cases': [], 'skipped': [], 'failures': []}
            for path in args.manifest:
                loaded = corpus.load_manifest(path)
                for key in ('cases', 'skipped', 'failures'):
                    corpus_report[key].extend(loaded.get(key, []))
        else:
            corpus_report = corpus.build_corpus(args.out / 'corpus', args.profile, timeout=args.timeout)
            corpus_report['cases'].extend(flow.build_flow_corpus(args.out / 'corpus' / 'flow'))
        if args.case:
            for key in ('cases', 'skipped', 'failures'):
                corpus_report[key] = [row for row in corpus_report.get(key, [])
                                      if any(fnmatch.fnmatchcase(row['id'], pattern) for pattern in args.case)]
        identifiers = [row['id'] for row in corpus_report['cases']]
        if len(set(identifiers)) != len(identifiers):
            raise ValueError('duplicate case IDs across corpus manifests')
        write_json(args.out / 'corpus.json', corpus_report)
        if not identifiers and not (args.build_only and (corpus_report['skipped'] or corpus_report['failures'])):
            raise ValueError('no runnable corpus cases match this selection; see corpus.json')
        if args.build_only:
            print(f"Built {len(identifiers)} cases; {len(corpus_report['skipped'])} skipped; {len(corpus_report['failures'])} failed. {args.out / 'corpus.json'}")
            return int(bool(corpus_report['failures']) or (args.require_full_matrix and bool(corpus_report['skipped'])))
        if not identifiers:
            raise ValueError('no runnable corpus cases match this selection; see corpus.json')
        paths = {'decomp': executable(args.decomp), 'ghidra': executable(args.ghidra)}
        reviews = json.loads(args.reviews.read_text())['reviews'] if args.reviews else []
        report = {'schema_version': SCHEMA_VERSION, 'created_at': datetime.now(timezone.utc).isoformat(),
                  'environment': environment(paths), 'corpus': corpus_report, 'results': [], 'gates': [],
                  'measurement_contract': {'version': 2, 'samples': args.samples, 'seed': args.seed,
                                           'max_functions': args.max_functions, 'timeout': args.timeout,
                                           'function_timeout': args.function_timeout,
                                           'behavior_optimizations': ['O0', 'O2'], 'measure_edits': args.measure_edits}}
        write_json(args.out / 'report.json', report)
        for case in corpus_report['cases']:
            for tool in selected_tools:
                runs = []
                for number in range(1, args.repeats + 1):
                    directory = args.out / 'results' / case['id'] / tool / f'run-{number}'
                    print(f"Measuring {case['id']} / {tool} / {number}…", flush=True)
                    if paths[tool]:
                        action = adapters.run_decomp if tool == 'decomp' else adapters.run_ghidra
                        observation = action(paths[tool], case['binary'], directory / 'export', timeout=args.timeout,
                                             function_timeout=args.function_timeout, max_functions=args.max_functions,
                                             entries=selected_entries(case))
                    else:
                        observation = skipped_observation(tool, f'{tool} executable unavailable or not configured')
                        write_json(directory / 'export' / 'observation.json', observation)
                    if args.measure_edits and paths[tool]:
                        if tool == 'decomp' and observation['discovery'].get('functions'):
                            at = observation['discovery']['functions'][0]['address']
                            observation['edit'] = adapters.run_decomp_edit(paths[tool], case['binary'], directory / 'edit',
                                                                          address=at, timeout=args.timeout)
                        else:
                            observation['edit'] = {'status': 'skipped', 'reason': 'equivalent edit workload unavailable for this tool/input'}
                    native = behavior.run_behavior(case, observation, directory / 'behavior', cc=args.cc,
                                                   samples=args.samples, seed=args.seed, timeout=args.function_timeout)
                    measured = metrics.score(case, observation, native, reviews)
                    run = {'number': number, 'status': observation['status'], 'reason': observation.get('reason'),
                           'observation': str(directory / 'export' / 'observation.json'), 'metrics': measured}
                    write_json(directory / 'result.json', run)
                    runs.append(run)
                first = runs[0]
                result = {'case_id': case['id'], 'tool': tool, 'binary_sha256': case['sha256'],
                          'reference_sha256': json_digest(case['reference']), 'status': first['status'],
                          'reason': first['reason'], 'metrics': first['metrics'], 'repeats': summarize_repeats(runs),
                          'runs': [{'number': run['number'], 'status': run['status'], 'observation': run['observation'],
                                    'discovery_complete': run['metrics']['discovery']['discovery_complete'],
                                    'behavior_totals': run['metrics']['behavior']['totals']} for run in runs]}
                report['results'].append(result)
                write_json(args.out / 'report.json', report)
        if args.baseline:
            report['baseline'] = metrics.compare_baseline(report, json.loads(args.baseline.read_text()))
        report['gates'] = acceptance_gates(args, report)
        report['completed_at'] = datetime.now(timezone.utc).isoformat()
        write_json(args.out / 'report.json', report)
        write_json(args.out / 'review-template.json', make_review_template(report))
        (args.out / 'scorecard.md').write_text(scorecard(report))
        print(f"Scorecard: {args.out / 'scorecard.md'}\nMachine-readable report: {args.out / 'report.json'}", flush=True)
        return int(bool(corpus_report['failures']) or any(not gate['passed'] for gate in report['gates']))
    except (OSError, ValueError, KeyError, corpus.CorpusError) as error:
        print(f'Benchmark failed: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

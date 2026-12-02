"""Example analyzer: flag functions with at least 100 recovered instructions."""
import json
import sys

context = json.load(sys.stdin)
assert context['schema'] == 'decomp-analyzer-input/1'
functions = context['functions']
if isinstance(functions, dict):
    functions = functions['functions']
records = [dict(func=row['address'], comment=f"Review large function: {row['instructions']} instructions")
           for row in functions if row['instructions'] >= 100]
json.dump(dict(schema='decomp-analyzer-result/1', annotations=records,
               diagnostics=[f'Examined {len(functions)} recovered functions.']), sys.stdout)

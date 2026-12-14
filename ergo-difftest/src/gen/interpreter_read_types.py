#!/usr/bin/env python3
"""Hand-serialize spends whose type checks use the types a read gave variables
and placeholders: after a box value whose script rebinds a variable, and after
a box script kept unparsed that leaves its constants installed. Each is spent
as the script itself and, for the variables, as a payload deserialized from a
context variable or a register. gen-cost-fixture.sh supplies the oracle."""
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts'))
from cost_fixture_io import fixture_path, read_fixture_text, write_fixture_text
from interpreter_cost import BASE, OUT, vlq


def main():
    pk = bytes.fromhex('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
    pk_const = b'\x08\xcd' + pk

    def box(script):
        return b'\x01' + script + b'\x00\x00\x00' + bytes(32) + b'\x00'

    binds = {
        # { val v1 = 1; sigmaProp(v1 == 1) }, and likewise Long and SigmaProp
        'int': bytes.fromhex('00d801d6010402d19372010402'),
        'long': bytes.fromhex('00d801d6010502d19372010502'),
        'sigma': b'\x00\xd8\x01\xd6\x01' + pk_const + b'\x72\x01',
        'none': bytes.fromhex('0008d3'),
    }
    # Size-delimited scripts with one constant and the root `placeholder(0)`:
    # Coll[Byte] and Int roots are kept unparsed and leave their constants
    # installed; a SigmaProp root parses and puts the reader's back.
    leaks = {
        'bytes': bytes.fromhex('1805010e007300'),
        'int': bytes.fromhex('18050104007300'),
        'sigma': b'\x18\x25\x01' + pk_const + b'\x73\x00',
    }
    eq_v1 = bytes.fromhex('d19372017201')
    exprs = []
    for label, script in binds.items():
        pre = b'\xd8\x02\xd6\x01' + pk_const + b'\xd6\x02\x63' + box(script)
        exprs.append((f'rebind-{label}', pre + eq_v1))
        exprs.append((f'rebind-{label}-valdef', b'\xd8\x03\xd6\x01' + pk_const + b'\xd6\x02\x63'
                      + box(script) + bytes.fromhex('d6037201d19372037203')))
    for label, script in leaks.items():
        exprs.append((f'leak-{label}', b'\xd8\x01\xd6\x01\x63' + box(script) + bytes.fromhex('d19373007300')))
    cases = []

    def case(name, tree, registers=b'\x00', ext='00'):
        box_hex = (vlq(1000000) + tree + b'\x00\x00' + registers + bytes(33)).hex()
        request = dict(BASE, tree_hex=tree.hex(), self_box_hex=box_hex, inputs_hex=[box_hex],
                       tree_version_expected=tree[0] & 7, activated_version=3, ctx_ext_hex=ext)
        cases.append({'name': name, 'request': request})

    for label, expr in exprs:
        if label.startswith('leak'):
            # The script itself, with the tree's own SigmaProp constant. A
            # deserialized payload has no constants to read a placeholder from.
            case(f'script-{label}', b'\x10\x01' + pk_const + expr)
            continue
        case(f'script-{label}', b'\x00' + expr)
        payload = b'\x0e' + vlq(len(expr)) + expr
        case(f'context-{label}', bytes.fromhex('00d40800'), ext=(b'\x01\x00' + payload).hex())
        case(f'register-{label}', bytes.fromhex('00d5040800'), registers=b'\x01' + payload)
    path = OUT / 'read-types.json.gz'
    fixture = {'ledger': ['INTERP-deser-subst'], 'cases': cases}
    if fixture_path(path).exists():
        old = json.loads(read_fixture_text(path))
        if [c['request'] for c in old['cases']] == [c['request'] for c in cases]:
            fixture = old
    write_fixture_text(path, json.dumps(fixture, indent=2) + '\n')


if __name__ == '__main__':
    main()

# Nested script reader state and box index range reference verdicts

Captured **2026-12-13** with `scripts/jvm_serde_oracle/ErgoSerdeOracle.scala`
against the published sigma-state **6.0.6** and **6.0.7** artifacts (Scala
2.12.20, activated version 3). Both versions give the same verdict and the
same written bytes on every row. ACCEPT details are the bytes the JVM writes
back from the parsed value (`-` where that write throws); REJECT details name
the thrown exception. Replay with columns 2 and 5 as `surface hex` lines:

```sh
cut -f2,5 nested_tree_reader_state.tsv | grep -v '^#' | tr '\t' ' ' \
  | scala-cli run scripts/jvm_serde_oracle/ErgoSerdeOracle.scala
```

## Constant store left by a script kept unparsed

`ErgoTreeSerializer.deserializeErgoTree` installs a store of the tree's
constants after reading them and puts the previous store back only when the
tree parses. A size-delimited box script that throws a `ValidationException`
(rule 1001, an unknown method, ...) is kept as `UnparsedErgoTree` with its
store still installed, so the placeholders the enclosing script reads after
the box constant take their type and index bound from that store.

- `leaked_type_rule1001_*`: the box script's store holds one `Int`; the outer
  root placeholder 0 (own constant `SigmaProp`) reads as `Int`. Sizeless: the
  tree is rejected; sized: it is kept unparsed.
- `leaked_index_out_of_store*`: placeholder 1 past the one-entry store throws
  `ArrayIndexOutOfBoundsException`, which is not wrapped even under a size bit.
- `leaked_by_unknown_method`, `leaked_from_deeper_box`: the store left is the
  one installed where the inner script threw, including one left by a box
  script nested deeper inside it.
- `leaked_type_upcast_v0`: before tree version 3 the builder inserts
  `Upcast(placeholder, Long)` for the `Int`-typed placeholder; the written
  tree carries `7e730005`. `leaked_type_v3_no_upcast`: from version 3 the
  same shape fails the SameType check.
- `restored_after_parsed_box`, `own_type_no_upcast_v0`,
  `valuse_of_placeholder_read_before_box`: controls that keep the own store.
- `tx_*`: the same inside transaction outputs; a store left by one output
  script does not reach the next (each script installs its own), and the
  inserted `Upcast` is part of the written transaction and so of its id.
- `ext_*`, `reg_*`, `*_register_tuple_placeholder*`: a register or context
  extension value accepts a placeholder inside a tuple (only the outer value is
  cast to `EvaluatedValue`). The placeholder takes its type from the store
  current where the value is read: the enclosing script's for a box value in a
  script body, one a script kept unparsed left behind, or none (an empty store,
  `ArrayIndexOutOfBoundsException`) at the top of a transaction or in a
  script's segregated constants.
- `fuzz_*`: the fuzz inputs that found the divergence. `fuzz_rt303b` is
  rejected by the builder's SameType check on `EQ(box, ValDef(...))`, whose
  function type needs a binding made before the box. The node test skips this
  row: the node does not keep the type of a binding made before a box
  constant, so it accepts the script.

## Box index of 32768 or more

`ErgoBox.sigmaSerializer.parse` reads the index with `getUShort` and keeps it
as `index.toShort`, so 32768 and above become negative; writing the box back
(`putUShort`) then throws `IllegalArgumentException` ("Value -32768 is out of
unsigned short range"). `ErgoTransaction` computes `bytesToSign` while it is
parsed, which writes context extension values, output registers and parsed
output scripts, so a transaction holding such a box value in any of those is
rejected. A box inside a script kept unparsed is written verbatim and
accepted; a standalone constant or box candidate parses (its write fails).

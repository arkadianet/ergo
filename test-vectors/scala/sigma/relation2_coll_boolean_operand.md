# Relation2 over an all-constant Coll[Boolean] reference results

Captured **2026-12-14** with `scripts/jvm_serde_oracle/ErgoSerdeOracle.scala`
against the published sigma-state **6.0.6** and **6.0.7** artifacts (Scala
2.12.20, activated version 3). Both versions give the same verdict and bytes
on every row. Details are the bytes the JVM writes back. Replay with columns 2
and 5 as `surface hex` lines:

```sh
cut -f2,5 relation2_coll_boolean_operand.tsv | grep -v '^#' | tr '\t' ' ' \
  | scala-cli run scripts/jvm_serde_oracle/ErgoSerdeOracle.scala
```

## What sigma-state does

A `ConcreteCollection` whose element type is `Boolean` and whose items are all
constants reports the opcode `0x85` (`ConcreteCollection.companion`,
`values.scala:871-875`), so the value writer sends it to
`ConcreteCollectionBooleanConstantSerializer`: a count and the packed bits.
`Relation2Serializer.serialize` writes each operand with `putValue` unless
both are Boolean constants, so such a collection is written as `0x85` when it
is an operand of `==`, `!=`, `<`, `<=`, `>`, `>=`, `||`, `&&` or `^` too.
`Relation2Serializer.parse` takes a leading `0x85` as the packed pair of two
Boolean constants, so when the collection is the first operand those bytes
read back as another expression.

Box scripts, registers and context-extension values are written from the
parsed values (`ErgoBoxCandidate.scala:142`, `:171-175`;
`ContextExtension.scala:44-51`), so the box id and the transaction id are
hashes of this form. A box stored in this form is read again as sigma-state
reads it when it is spent in a later block.

## Rows

- `reg_*`: the shape in a tuple or collection item of R4, on a standalone box
  (`_cand`), a transaction output (`_txout`) and a context-extension value
  (`_txext`): both operands, the right one only, the left one only, `!=`,
  items written as inline constants, empty collections, and a `Coll[Boolean]`
  holding the comparison.
- `tree_*`: the shape in a script body: version 0 without and with constant
  segregation, a collection of placeholders beside a packed one, and a
  size-delimited version 3 script, on its own and inside a box and a
  transaction output.

The `Global.serialize` results and costs of boxes with these registers are
the `serialize_child_rel_cc_*` rows in `global_serialize_register_children.tsv`.

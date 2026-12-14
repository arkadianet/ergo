# Global.serialize of register nodes reference results

Captured **2026-12-13** with `scripts/jvm_serde_oracle/ErgoSerdeOracle.scala`
against the published sigma-state **6.0.6** and **6.0.7** artifacts (Scala
2.12.20, activated version 3). Both versions give the same verdict, result and
cost on every row. `reduce` and `reduce_ctx` details are
`P:<reduced proposition>|<cost>`; `ergo_box_candidate` details are the bytes
the JVM writes back; REJECT details name the thrown exception. Replay with
columns 2 and 5 as `surface hex` lines:

```sh
cut -f2,5 global_serialize_register_children.tsv | grep -v '^#' | tr '\t' ' ' \
  | scala-cli run scripts/jvm_serde_oracle/ErgoSerdeOracle.scala
```

## What sigma-state does

A box register is read with `r.getValue()` and only the outer node is cast to
`EvaluatedValue` (`ErgoBoxCandidate.scala:229-231`), so a `Tuple` or
`ConcreteCollection` register can hold any node as an item, and a register
can be a `GroupGenerator` (`0x82`) or a packed `Coll[Boolean]` (`0x85`).
Such boxes are valid outputs. `Global.serialize` of the box writes each
register with `w.putValue(v)` (`ErgoBoxCandidate.scala:171-175`), the nodes
as read, and charges `StartWriterCost` (10) plus each `SigmaByteWriter` put:
`put`, `putUByte`, `putBoolean` and an option tag 1; `putUShort`, the signed
numerics and `putUInt` with a `DataInfo` 3; `putUInt` without one (`ValUse`
and `ValDef` ids) nothing; `putBytes` and `putBits` 3 + n. Each node puts its
opcode, then what its serializer puts. A type variable costs `put` 1,
`putUByte` 1 and `putBytes` 3 + the name length (`TypeSerializer.scala:123-127`).

## Rows

Each shape is a box constant in a v3 script with script `0008d3` and R4 set
to the shape. `*_bytes` compares `Global.serialize(box)` with the bytes the
writer gives back (`TrueLeaf` as `0101`, an all-constant `0x83`
`Coll[Boolean]` as `0x85`, a `FunDef` without type arguments as a `ValDef`);
`*_size` compares its size.

- `base_*`: items that are constants (costs the node already matched).
- `ph_*`: a `ConstantPlaceholder` item, typed by the enclosing script's
  store, in a tuple, a nested tuple or a collection, and at store index 1.
- `height_*`, `upcast_*`, `plus_*`, `func_*`, `gg_*`, `bools_*`, `block_*`,
  `rel_*`, `prop_*`, `select_*`, `byindex_*`, `method_*`, `if_*`, `one_*`,
  `sizeof_*`, `four_*`, `sigma_and_*`, `cc_bool_*`, `and_*`, `*_defined_*`,
  `*_get_*`, `deser_*`, `tagged_*`, `fundef_*`, `true_leaf_*`: one shape per
  node kind the writer emits (case objects, one to four children, the packed
  `Relation2` Boolean pair, placeholders, `ValUse`, `ValDef`, `FunDef`,
  `BlockValue`, `FuncValue`, method and property calls with and without a type
  argument, collections, tuples, field and register selection, context and
  register deserialization, `ByIndex` with and without a default, numeric
  casts, `TaggedVariable`).
- `func_*typevar*`, `fundef_child`, `fundef_block_child`: type variables in an
  argument type, in a `Coll`, a pair and a function type, and with a
  four-byte name.
- `self_*`: the same registers on a `SELF` box read from the wire
  (`reduce_ctx`), so they are reachable from any output on chain.
- `*_noref`: `bytesWithoutRef` of the same boxes, a check of the box writer
  alone.
- `rel_cc_*`: a comparison whose operand is an all-constant `Coll[Boolean]`
  item, written as `0x85` like any such collection (see
  `relation2_coll_boolean_operand.md`), in the same four forms (`_bytes`,
  `_size`, `_noref` and `self_*_size`).
- `ereg_child`, `getvar_child`: an `Option` typed item is rejected by rule
  1019 when the box is read.
- `apply_child`, `getreg_get_child`: a function application and the value
  of `SELF.getReg[Int](4)` as an item, typed from the parse of the register.
- `cand_*`: the box candidates parse as outputs; the detail is the written
  candidate.

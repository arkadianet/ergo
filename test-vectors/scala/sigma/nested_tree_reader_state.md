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
- `typed_*_no_store`, `*_no_store`: outside any script (a context extension or
  register value, a box candidate, a standalone constant, or a box in a
  script's segregated constants) the reader holds an empty store, so every
  placeholder throws `ArrayIndexOutOfBoundsException`, also one under a typed
  node (`Upcast`, `BoolToSigmaProp`, `SizeOf`) inside a tuple or collection.
- `*_after_left_store`, `*_past_left_store`, `*_left_store`: a store left by a
  script kept unparsed types and bounds the placeholders of later register
  values, standalone or in a box candidate, and of box registers inside the
  segregated constants of a later script, which are read before that script
  installs its own store.
- `failure_before_constants_*`, `*_kept_over_failure_before_constants`,
  `*_kept_over_position_limit`, `upcast_after_failure_before_constants*`: a
  size-delimited box script that throws before it installs its own store (an
  `Option` constant in a version 0 script, or the 4096-byte position limit) is kept unparsed and leaves the store that was
  current before it: the enclosing script's own, or one an earlier script
  left. Placeholders read after it take their bound and type from that store;
  in a version 0 script an `Int` placeholder compared with a `Long` gets an
  `Upcast`, which changes the written transaction and its id.
- `checkpoint_in_constants_*`, `tx_checkpoint_in_constants_*`: a method that
  does not resolve, in a tuple of a box register among a size-delimited
  script's segregated constants, throws before the script installs its own
  store. The script is kept unparsed and leaves the store current before it,
  whether or not the rest of the script would parse: the enclosing script's
  own (its root placeholder keeps the type `SigmaProp`), or at the top of a
  transaction an empty one (a placeholder in a later register value fails).
  Controls: the same scripts with a method that resolves.
- `*_sized_script_constants_left_store`, `*_sizeless_script_constants_left_store`:
  a script that parses puts back the store that was current after its
  segregated constants were read (`previousConstantStore` is taken after
  `deserializeConstants`). When a box script among those constants was kept
  unparsed, that is the store it left, so it outlives the script and types
  and bounds the placeholders read after it: in the registers of the same
  box candidate or output, or in a box register later in the enclosing
  script. Sized and sizeless scripts behave alike.
- `rule1001_*`, `tx_rule1001_*`: rule 1001 prints the root it refuses into
  the `ValidationException` (`Array[Any](root)`). Printing a box value
  evaluates its registers (`CBox.regs`), and `Tuple.value` /
  `ConcreteCollection.value` throw `AssertionError` on an item that is not an
  evaluated value (a cast or a placeholder), also in a box nested in a
  register. That error is not a `ValidationException`, so even a
  size-delimited script is rejected instead of being kept unparsed. Controls:
  a box whose registers hold only constants, and a root that refers to such a
  box through a placeholder (`ConstantPlaceholder` prints only its index and
  type), are kept unparsed.
- `fuzz_*`: the fuzz inputs that found the divergence. `fuzz_rt303b` is
  rejected by the builder's SameType check on `EQ(box, ValDef(...))`, whose
  function type needs a binding made before the box: the box's script binds
  nothing, so `valDefTypeStore` still holds that binding's type after it.

## Binding types over a box value

`valDefTypeStore` maps each binding id to the type its `ValDef` (or
`FuncValue` argument) gave it. It lives on the reader and is never reset, so
the script of a box value in the body writes into the same store. A box whose
read binds nothing leaves it as it was: a later `ValUse` keeps the type bound
before the box, and the builder's `SameType` check on `EQ(ValUse, true)`
throws `ConstraintFailed` for a `Long` binding (a hard reject, sized or not).

- `binding_type_kept_over_box_binding_nothing*`: the box's script, and a box
  in a register of the box, bind nothing; the `Long` binding is compared with
  `true`. `_matching` binds a `Boolean` instead and parses.
- `binding_type_over_box_rebinding_it`,
  `binding_type_over_box_with_register_box_rebinding_it`: the box's script
  (or one in its register) binds the same id as a `Boolean` first, so the
  comparison parses.

## Register items typed where they are read

A register or context-extension value is read with `r.getValue()` and cast
to `EvaluatedValue` at its outer node only, so a `Tuple` (`0x86`) or
`ConcreteCollection` (`0x83`) can hold a `ConstantPlaceholder`.
`ConstantPlaceholderSerializer.parse` gives the placeholder the type of the
constant store current where it is read, and `CheckV6Type` (rule 1019) checks
the value's type from those item types. A box value later in the same tuple
whose script is kept unparsed can leave its own store installed, but the
placeholder's type stays the one it was read with.

Each value is `Tuple(box A, placeholder 0, box B)` (or a variant), where box
A's script is kept unparsed and leaves a one-entry store (`Int`, `Long` or
`UnsignedBigInt`), and box B's script, also kept unparsed, leaves another
(`b_empty`: no constants). Prefixes: `cand_` a box candidate, `txout_` an
output register, `txext_` a context-extension value, `tree_body_box_` and
`sized_tree_body_box_` a box constant in a script body, `const_box_` a box
constant.

- `*_b_empty`, `*_b_long`, `*_a_int2_ph1_b_long`, `*_plus_*`: accepted; the
  placeholder keeps the type and index bound of box A's store.
- `*_a_ubi_b_int`, `*_nested_a_ubi_*`: rejected by rule 1019 for the
  `UnsignedBigInt` placeholder, also inside a nested tuple; `*_a_int_b_ubi`
  is accepted. Under a size bit (`sized_tree_body_box_a_ubi_b_int`) the
  script is kept unparsed, so spending it fails.
- `*_ctrl`, `*_no_b_ctrl`: controls without box B, or with a box B whose
  script parses.
- `*_coll_tuple_*`: the same inside a `Coll[(Box, T)]`; a collection item's
  type must equal the declared item type.

## Register items kept as expressions

Every item of such a `Tuple` or `ConcreteCollection` that is not an evaluated
value keeps the type its node was built with, and rule 1019 judges the value
by those types. That includes a type that keeps a type variable: `Option.map`,
`Option.filter` or `Coll.get` on a receiver of another type is built with the
type `Option[R]`.

Prefixes: `item_type_cand_` a box candidate, `item_type_*_txout` and
`item_type_*_txext` an output register and a context-extension value,
`item_type_tree_v0u_`/`v0s_`/`v3u_`/`v3s_` a box constant in a version 0 or
3 script without (`u`) or with (`s`) a size bit, `item_type_cc_` an `0x83`
collection item.

- `optmap`, `optfilter`, `gsome`, `gnone`, `getreg`, `getvar`, `ctxheaders`,
  `tounsigned`, `collget`, `apply_opt`, `if_opt_then`, `valuse_opt`: an item
  of type `Option`, `Header` or `UnsignedBigInt`, rejected by a validation
  rule. With a size bit the script is kept unparsed instead, and spending it
  fails (`item_type_reduce_*`).
- `*_on_int`, `*_on_any`: the same calls on a receiver that is not an
  `Option` or collection; rejected for the `Option[R]` type.
- `apply_int`, `valuse_of_earlier_item`: a function application, and a use
  of a binding from an earlier item of the same value; accepted.
- `*_ctrl`, `optget`, `optgetorelse*`, `byindex_tuple`, `if_int_then_opt_else`:
  controls of a type without those types; accepted.

## Box values of one script share its constants

`shared_store_*`: several box constants in one script body that keep the
script's constants for their registers, with placeholders between them; a box
whose script is kept unparsed and leaves another store between them
(`a2`, `a2b`, `a9`); `Coll[Box]` and `(Box, Box)` constants; boxes nested in
registers of boxes; and inner scripts, sized or not, with box constants of
their own. Each row is read (`ergo_tree`) and reduced (`reduce`).

## Box index of 32768 or more

`ErgoBox.sigmaSerializer.parse` reads the index with `getUShort` and keeps it
as `index.toShort`, so 32768 and above become negative; writing the box back
(`putUShort`) then throws `IllegalArgumentException` ("Value -32768 is out of
unsigned short range"). `ErgoTransaction` computes `bytesToSign` while it is
parsed, which writes context extension values, output registers and parsed
output scripts, so a transaction holding such a box value in any of those is
rejected. A box inside a script kept unparsed is written verbatim and
accepted; a standalone constant or box candidate parses (its write fails).

## Evaluation (`nested_tree_reader_state_eval.tsv`)

Results of the oracle's `reduce` surface (the tree reduced against a fixed
dummy context) and `reduce_ctx` surface (a context extension and a `SELF`
box candidate read from the wire), as `P:<reduced proposition>|<cost>`.

- `body_box_register_tuple_placeholder*`, `box_script_register_tuple_placeholder_own`,
  `upcast_after_*`: trees accepted with a placeholder typed by a store current
  at that point reduce; the box value is never read again by sigma-state. The
  node reads an `SBox` constant again when it evaluates it, under the store
  kept with the value for this purpose (`BoxReadStore`).
- `body_box_script_kept_unparsed_by_position_limit`, `kept_box_*`: a box
  constant whose script (or a script in a box in its register, or in its own
  script's constants) is read up to the script's 4096-byte window, past the
  end of the box, and kept unparsed there. The input runs on past the tree to
  supply those bytes. sigma-state keeps the box it parsed: its value, bytes,
  id, `bytesWithoutRef`, `creationInfo`, registers and `Global.serialize`
  evaluate. Read from its own bytes alone, the box would end inside the
  script's window and fail to read, so the node keeps such a box as parsed
  (`BoxReadStore::parsed_box`). `kept_box_in_script_constants_*` expect the
  written form of `TrueLeaf` (`0101`), which differs from the received `7f`.
- `box_script_kept_unparsed_in_box_serialize`: a box script kept unparsed by
  rule 1001 within the box; `Global.serialize` of the box evaluates.
- `body_nested_box_register_tuple_placeholder*`,
  `body_box_tuple_nested_box_register_tuple_placeholder`: the placeholder is in
  a box nested in a register of the box constant; the node keeps the store
  with the outer box too, so its second read types the nested box the same way.
- `deserialized_*_index_*`: `Global.deserializeTo[Box]` of a box whose index
  is 32767, 32768 or 65535. `id`, `bytes`, `bytesWithoutRef`, `creationInfo`,
  `R3` and `==` read the retained bytes or the negative `Short` and evaluate;
  `Global.serialize` of the box, alone or in a collection, writes it and
  throws `IllegalArgumentException` for 32768 and 65535.
- `sized_tree_body_box_*`, `ev_self_plain_*`: reductions of the register item
  rows above. `ev_self_r4_*` and `ev_ext_*` read such a register or extension
  value at evaluation; both sides fail there (sigma-state on the
  `ConstantPlaceholder` item, which is not an evaluated value), so the item
  type matters only to parsing.
- `item_type_reduce_*`, `shared_store_*`: reductions of the register item
  rows and the shared-store rows above, with the JVM's result and cost.

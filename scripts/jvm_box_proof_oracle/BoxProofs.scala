// Prints test-vectors/scala/box_proofs.json: batch proofs of
// POST /utxo/getBoxesBinaryProof, made with the prover of the Scala node.
//
// `UtxoStateReader.generateBatchProofForBoxes` (node 6.0.9) performs one Lookup
// per id on its `BatchAVLProver`, ignores the result of each, and returns
// `generateProof()`. This does the same over a tree of 200 made-up boxes.
//
//   scala-cli run scripts/jvm_box_proof_oracle/BoxProofs.scala
//
//> using scala 2.12
//> using dep org.scorexfoundation::scrypto:3.1.1

import scorex.crypto.authds.avltree.batch._
import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.hash.{Blake2b256, Digest32}
import com.google.common.primitives.Ints
import scorex.util.encode.Base16

object BoxProofs {
  type H = Blake2b256.type
  def key(n: Int): Array[Byte] = Blake2b256(Ints.toByteArray(n))
  def main(a: Array[String]): Unit = {
    val count = 200
    val prover = new BatchAVLProver[Digest32, H](keyLength = 32, valueLengthOpt = None)(Blake2b256)
    (0 until count).foreach { n =>
      prover.performOneOperation(Insert(ADKey @@ key(n), ADValue @@ Array.fill(40 + n % 7)(n.toByte))).get
    }
    prover.generateProof()
    val root = Base16.encode(prover.digest)
    val edge = Seq(Array.fill(32)(0.toByte), Array.fill(32)(-1: Byte))
    val lists: Seq[(String, Seq[Array[Byte]])] = Seq(
      "empty" -> Seq.empty,
      "present" -> Seq(key(7)),
      "absent" -> Seq(key(9000)),
      "mixed" -> Seq(key(150), key(9001), key(3), key(9002), key(42)),
      "repeated" -> Seq(key(3), key(9001), key(3), key(3), key(9001)),
      "mixed reversed" -> Seq(key(42), key(9002), key(3), key(9001), key(150)),
      "many" -> (0 until 100).map(n => key(n * 3)),
      // UtxoStateReader.generateBatchProofForBoxes drops the failed Try of each of these
      "skipped by Scala" -> (Seq(key(7)) ++ edge ++ Seq(Array.fill(31)(5.toByte)))
    )
    val cases = lists.map { case (name, ids) =>
      val failed = ids.map(id => prover.performOneOperation(Lookup(ADKey @@ id)).isFailure)
      val proof = Base16.encode(prover.generateProof())
      s"""    {"name": "$name", "failed": ${failed.count(identity)}, "ids": [${ids.map(i => "\"" + Base16.encode(i) + "\"").mkString(", ")}], "proof": "$proof"}"""
    }
    require(Base16.encode(prover.digest) == root)
    println(s"""{\n  "root": "$root",\n  "cases": [\n${cases.mkString(",\n")}\n  ]\n}""")
  }
}

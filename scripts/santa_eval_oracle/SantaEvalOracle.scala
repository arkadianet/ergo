// JIT cost of every entry of a santa-eval/v2 vector. Run from the repository root:
// scala-cli run -q scripts/santa_eval_oracle/SantaEvalOracle.scala -- <vector.json>
// Emits <entry> TAB <JIT cost, or "errored">. Never reads `expected`.
// An entry's root need not be a SigmaProp: its expression is read on its own, as
// SANTA's lenient reader does, and evaluated with the entry's input bound to
// context variable 1.
// Until ergo-core 6.0.9 is published locally, the same classes can come from an
// assembled node jar: leave the `dep` and `repository` lines out and add
// `--jar <node jar>`.
//> using repository "ivy2Local"
//> using scala 2.12
//> using dep org.scorexfoundation::sigma-state:6.0.10
//> using dep org.ergoplatform::ergo-core:6.0.9

import io.circe.Json
import io.circe.parser.parse
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import scorex.util.encode.Base16
import sigma.VersionContext
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.AvlTreeData
import sigma.eval.CostDetails
import sigma.interpreter.ContextExtension
import sigma.serialization.ErgoTreeSerializer.DefaultSerializer
import sigma.serialization.SigmaSerializer
import sigma.{Colls, Header, PreHeader}
import sigma.data.CGroupElement
import sigmastate.eval.CPreHeader
import sigmastate.interpreter.{CErgoTreeEvaluator, CostAccumulator}
import scala.util.{Failure, Success, Try}

object SantaEvalOracle {
  private def evaluate(entry: Json): Try[Int] = {
    val c = entry.hcursor
    def get[T: io.circe.Decoder](path: String*): T =
      path.foldLeft(c: io.circe.ACursor)(_.downField(_)).as[T].fold(throw _, identity)
    val activated = get[Int]("version", "activated").toByte
    val version = get[Int]("version", "ergoTree").toByte
    require(get[String]("input", "kind") == "Int")
    val bytes = Base16.decode(get[String]("tree_bytes_hex")).get
    VersionContext.withVersions(activated, version) {
      val reader = SigmaSerializer.startReader(bytes)
      val (header, _, constants, body) = DefaultSerializer.deserializeHeaderWithTreeBytes(reader)
      require(ErgoTree.getVersion(header) == version)
      val exprReader = SigmaSerializer.startReader(body)
      exprReader.constantStore = new sigma.serialization.ConstantStore(constants)
      val expr = exprReader.getValue()
      val generator = CryptoConstants.dlogGroup.generator
      val self = new ErgoBox(1000000L, ErgoTree.fromProposition(TrueLeaf.toSigmaProp),
        Colls.emptyColl, Map.empty, scorex.util.ModifierId @@ ("00" * 32), 0, 0)
      val tx = new ErgoLikeTransaction(IndexedSeq.empty, IndexedSeq.empty, IndexedSeq(self))
      val context = new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header],
        CPreHeader(1.toByte, Colls.fromArray(new Array[Byte](32)), 0L, 0L, 0,
          CGroupElement(generator), Colls.fromArray(new Array[Byte](3))): PreHeader,
        IndexedSeq.empty, IndexedSeq(self), tx, 0,
        ContextExtension(Map(1.toByte -> IntConstant(get[Int]("input", "value")))),
        ValidationRules.currentSettings, 1000000L, 0L, activated).withErgoTreeVersion(version)
      val cost = new CostAccumulator(JitCost(0), Some(JitCost(10000000)))
      Try(CErgoTreeEvaluator.eval(context.asInstanceOf[ErgoLikeContext].toSigmaContext(), cost,
        constants, expr, CErgoTreeEvaluator.DefaultEvalSettings)).map(_ => cost.totalCost.value)
    }
  }

  def main(args: Array[String]): Unit = {
    val text = new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(args(0))), "UTF-8")
    val entries = parse(text).fold(throw _, _.hcursor.get[Vector[Json]]("entries").fold(throw _, identity))
    entries.foreach { entry =>
      val name = entry.hcursor.get[String]("name").fold(throw _, identity)
      println(name + "\t" + (evaluate(entry) match {
        case Success(cost) => cost.toString
        case Failure(_) => "errored"
      }))
    }
  }
}

import mill._, scalalib._

object app extends ScalaModule {
  def scalaVersion = "3.3.1"
  def ivyDeps = Agg(ivy"io.cdxcanary::billing:1.0.0")
}

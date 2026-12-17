// NezhaVault Scala 3 极简读取示例（调用 nezha-admin，零依赖）。
// 用法：scala demo/scala/GetSecret.scala testing | testing.1 [--raw]

import java.nio.charset.StandardCharsets

object GetSecret:
  def getSecret(key: String): String =
    val bin = Option(System.getenv("NEZHA_ADMIN_BIN")).filter(_.nonEmpty).getOrElse("nezha-admin")
    val p = ProcessBuilder(bin, "get", key, "--raw").start()
    val out = p.getInputStream.readAllBytes()
    val err = p.getErrorStream.readAllBytes()
    if p.waitFor() != 0 then
      throw RuntimeException(String(err, StandardCharsets.UTF_8).trim)
    String(out, StandardCharsets.UTF_8)

  def main(args: Array[String]): Unit =
    val raw = args.contains("--raw")
    val key = args.find(!_.startsWith("-")).getOrElse("testing")
    val value = getSecret(key)
    if raw then print(value) else println(s"[scala] $key = $value")

// NezhaVault 零依赖 Scala 3 (JVM 16+) 原始二进制帧客户端示例。
// 仅使用 Scala / JDK 标准库（UnixDomainSocketAddress + SocketChannel），内置 SM3 与 HMAC-SM3。
//
// 用法：
//   scala demo/scala/GetSecret.scala testing
//   scala demo/scala/GetSecret.scala testing.1
//   NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> scala demo/scala/GetSecret.scala prod_api.1 --raw

import java.io.ByteArrayOutputStream
import java.net.{StandardProtocolFamily, UnixDomainSocketAddress}
import java.nio.{ByteBuffer, ByteOrder}
import java.nio.channels.SocketChannel
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.security.SecureRandom
import java.time.Instant
import scala.jdk.CollectionConverters.*

object GetSecret:
  private val ReqMagic = 0x4E5A5631
  private val RespMagic = 0x4E5A5231
  private val OpSecretGet: Byte = 0x11
  private val TagName = 0x0001
  private val TagValue = 0x0002
  private val TagVersion = 0x0003
  private val FlagExplicit: Short = 0x0001

  private def rotl(x: Int, n: Int): Int = Integer.rotateLeft(x, n & 31)
  private def p0(x: Int): Int = x ^ rotl(x, 9) ^ rotl(x, 17)
  private def p1(x: Int): Int = x ^ rotl(x, 15) ^ rotl(x, 23)

  def sm3(data: Array[Byte]): Array[Byte] =
    val h = Array(
      0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
      0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    )
    val bitLen = data.length.toLong * 8L
    val pad = ((56 - ((data.length + 1) % 64)) + 64) % 64
    val msg = new Array[Byte](data.length + 1 + pad + 8)
    System.arraycopy(data, 0, msg, 0, data.length)
    msg(data.length) = 0x80.toByte
    ByteBuffer.wrap(msg, msg.length - 8, 8).order(ByteOrder.BIG_ENDIAN).putLong(bitLen)

    val w = new Array[Int](68)
    val bb = ByteBuffer.wrap(msg).order(ByteOrder.BIG_ENDIAN)
    var off = 0
    while off < msg.length do
      for i <- 0 until 16 do w(i) = bb.getInt(off + i * 4)
      for j <- 16 until 68 do
        w(j) = p1(w(j - 16) ^ w(j - 9) ^ rotl(w(j - 3), 15)) ^ rotl(w(j - 13), 7) ^ w(j - 6)
      var (a, b, c, d, e, f, g, hh) = (h(0), h(1), h(2), h(3), h(4), h(5), h(6), h(7))
      for j <- 0 until 64 do
        val tj = if j < 16 then 0x79cc4519 else 0x7a879d8a
        val ss1 = rotl(rotl(a, 12) + e + rotl(tj, j), 7)
        val ss2 = ss1 ^ rotl(a, 12)
        val ff = if j < 16 then a ^ b ^ c else (a & b) | (a & c) | (b & c)
        val gg = if j < 16 then e ^ f ^ g else (e & f) | (~e & g)
        val tt1 = ff + d + ss2 + (w(j) ^ w(j + 4))
        val tt2 = gg + hh + ss1 + w(j)
        d = c; c = rotl(b, 9); b = a; a = tt1
        hh = g; g = rotl(f, 19); f = e; e = p0(tt2)
      h(0) ^= a; h(1) ^= b; h(2) ^= c; h(3) ^= d
      h(4) ^= e; h(5) ^= f; h(6) ^= g; h(7) ^= hh
      off += 64

    val out = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN)
    h.foreach(out.putInt)
    out.array()

  def hmacSm3(key: Array[Byte], data: Array[Byte]): Array[Byte] =
    val k = new Array[Byte](64)
    if key.length > 64 then System.arraycopy(sm3(key), 0, k, 0, 32)
    else System.arraycopy(key, 0, k, 0, key.length)
    val inner = new Array[Byte](64 + data.length)
    val outer = new Array[Byte](96)
    for i <- 0 until 64 do
      inner(i) = (k(i) ^ 0x36).toByte
      outer(i) = (k(i) ^ 0x5c).toByte
    System.arraycopy(data, 0, inner, 64, data.length)
    System.arraycopy(sm3(inner), 0, outer, 64, 32)
    sm3(outer)

  private def hexDecode(s: String): Array[Byte] =
    require(s.length % 2 == 0, "odd hex length")
    Array.tabulate(s.length / 2)(i => Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16).toByte)

  private def tlv(tag: Int, value: Array[Byte]): Array[Byte] =
    ByteBuffer.allocate(4 + value.length).order(ByteOrder.BIG_ENDIAN)
      .putShort(tag.toShort).putShort(value.length.toShort).put(value).array()

  private def loadEnvFile(path: Path): Map[String, String] =
    if !Files.isRegularFile(path) then Map.empty
    else
      Files.readAllLines(path, StandardCharsets.UTF_8).asScala.flatMap { raw =>
        val line = raw.trim.stripPrefix("export ").trim
        if line.isEmpty || line.startsWith("#") || !line.contains("=") then None
        else
          val idx = line.indexOf('=')
          val k = line.substring(0, idx).trim
          val v = line.substring(idx + 1).trim.stripPrefix("\"").stripSuffix("\"").stripPrefix("'").stripSuffix("'")
          Some(k -> v)
      }.toMap

  private def readExact(ch: SocketChannel, dst: ByteBuffer): Unit =
    while dst.hasRemaining do
      if ch.read(dst) < 0 then throw new RuntimeException("unexpected EOF from vault")
    dst.flip()

  def main(args: Array[String]): Unit =
    val raw = args.contains("--raw")
    val keySpec = args.find(a => !a.startsWith("-")).getOrElse("testing")
    try
      val home = System.getProperty("user.home", "")
      val envPath = Option(System.getenv("NEZHA_ENV")).filter(_.nonEmpty).getOrElse(s"$home/.nezha/admin.env")
      val fcfg = loadEnvFile(Path.of(envPath))
      def pick(k: String, fb: String = ""): String =
        Option(System.getenv(k)).filter(_.nonEmpty).orElse(fcfg.get(k).filter(_.nonEmpty)).getOrElse(fb)

      val sockPath = pick("NEZHA_SOCKET", s"$home/.nezha/nezha.sock")
      val devId = pick("NEZHA_DEV_ID")
      val capId = pick("NEZHA_CAP_ID", pick("NEZHA_ADMIN_ID"))
      val capKeyHex = pick("NEZHA_CAP_KEY", pick("NEZHA_ADMIN_KEY"))
      require(capId.nonEmpty && capKeyHex.nonEmpty, "missing NEZHA_CAP_ID/NEZHA_CAP_KEY")
      val capKey = hexDecode(capKeyHex)
      val authType: Byte = if devId.isEmpty then 1 else 2
      val principal = (if devId.isEmpty then "admin" else devId).getBytes(StandardCharsets.UTF_8)
      val capIdBytes = capId.getBytes(StandardCharsets.UTF_8)

      val (name, verOpt) = keySpec.lastIndexOf('.') match
        case -1 => (keySpec, None)
        case dot =>
          val n = keySpec.substring(0, dot)
          val v = keySpec.substring(dot + 1).stripPrefix("v").toInt
          require(n.nonEmpty && v > 0, s"invalid key.version: $keySpec")
          (n, Some(v))

      val bodyOut = ByteArrayOutputStream()
      bodyOut.write(tlv(TagName, name.getBytes(StandardCharsets.UTF_8)))
      val flags: Short = verOpt match
        case Some(v) =>
          bodyOut.write(tlv(TagVersion, ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(v).array()))
          FlagExplicit
        case None => 0
      val body = bodyOut.toByteArray
      val authLen = 40 + principal.length + capIdBytes.length
      val nonce = new Array[Byte](16)
      SecureRandom().nextBytes(nonce)

      val hdr = ByteBuffer.allocate(48).order(ByteOrder.BIG_ENDIAN)
        .putInt(ReqMagic).put(1.toByte).put(OpSecretGet).putShort(flags)
        .putInt(body.length).putInt(authLen).putLong(1L).putLong(Instant.now().getEpochSecond)
        .put(nonce).array()
      val prefix = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN)
        .put(authType).put(1.toByte).putShort(principal.length.toShort)
        .putShort(capIdBytes.length.toShort).putShort(0.toShort).array()

      val transcript = ByteArrayOutputStream()
      transcript.write(hdr); transcript.write(prefix); transcript.write(principal)
      transcript.write(capIdBytes); transcript.write(body)
      val mac = hmacSm3(capKey, transcript.toByteArray)

      val frame = ByteArrayOutputStream()
      frame.write(hdr); frame.write(prefix); frame.write(mac)
      frame.write(principal); frame.write(capIdBytes); frame.write(body)

      val ch = SocketChannel.open(StandardProtocolFamily.UNIX)
      try
        ch.connect(UnixDomainSocketAddress.of(sockPath))
        val wb = ByteBuffer.wrap(frame.toByteArray)
        while wb.hasRemaining do ch.write(wb)

        val rh = ByteBuffer.allocate(32).order(ByteOrder.BIG_ENDIAN)
        readExact(ch, rh)
        require(rh.getInt(0) == RespMagic, "bad response magic")
        val status = rh.get(5) & 0xff
        require(status == 0, s"vault error status=$status")
        val rblen = rh.getInt(8)
        val rb = ByteBuffer.allocate(rblen).order(ByteOrder.BIG_ENDIAN)
        readExact(ch, rb)
        val rbody = rb.array()

        var off = 0
        var valOpt: Option[Array[Byte]] = None
        var gotVer = 0
        while off + 4 <= rbody.length do
          val tag = rb.getShort(off) & 0xffff
          val len = rb.getShort(off + 2) & 0xffff
          if tag == TagValue then valOpt = Some(rbody.slice(off + 4, off + 4 + len))
          else if tag == TagVersion && len == 4 then gotVer = rb.getInt(off + 4)
          off += 4 + len
        val value = valOpt.getOrElse(throw new RuntimeException("missing TAG_VALUE"))
        if raw then
          System.out.write(value)
          System.out.flush()
        else
          println(s"[scala] $keySpec (v$gotVer) = ${new String(value, StandardCharsets.UTF_8)}")
      finally ch.close()
    catch
      case e: Throwable =>
        System.err.println(s"[scala] error: ${e.getMessage}")
        sys.exit(1)

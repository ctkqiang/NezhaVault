#!/usr/bin/env ruby
# frozen_string_literal: true

# NezhaVault 零依赖 Ruby 原始二进制帧客户端示例。
# 仅使用 Ruby 标准库（socket / securerandom），内置 SM3 与 HMAC-SM3。
#
# 用法：
#   ruby demo/ruby/get_secret.rb testing
#   ruby demo/ruby/get_secret.rb testing.1
#   NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> ruby demo/ruby/get_secret.rb prod_api.1 --raw

require "socket"
require "securerandom"

module NezhaClient
  REQ_MAGIC = 0x4E5A5631
  RESP_MAGIC = 0x4E5A5231
  OP_SECRET_GET = 0x11
  TAG_NAME = 0x0001
  TAG_VALUE = 0x0002
  TAG_VERSION = 0x0003
  FLAG_EXPLICIT_VERSION = 0x0001
  MASK32 = 0xFFFFFFFF

  module_function

  def rotl(x, n)
    n &= 31
    (((x << n) & MASK32) | ((x & MASK32) >> (32 - n))) & MASK32
  end

  def p0(x)
    (x ^ rotl(x, 9) ^ rotl(x, 17)) & MASK32
  end

  def p1(x)
    (x ^ rotl(x, 15) ^ rotl(x, 23)) & MASK32
  end

  def sm3(data)
    msg = data.b.dup
    bit_len = msg.bytesize * 8
    msg << "\x80".b
    msg << "\x00".b until (msg.bytesize % 64) == 56
    msg << [bit_len].pack("Q>")

    h = [
      0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
      0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    ]

    0.step(msg.bytesize - 1, 64) do |off|
      w = msg.byteslice(off, 64).unpack("N16")
      (16..67).each do |j|
        w << ((p1((w[j - 16] ^ w[j - 9] ^ rotl(w[j - 3], 15)) & MASK32) ^
               rotl(w[j - 13], 7) ^ w[j - 6]) & MASK32)
      end
      a, b, c, d, e, f, g, hh = h
      64.times do |j|
        tj = j < 16 ? 0x79cc4519 : 0x7a879d8a
        ss1 = rotl((rotl(a, 12) + e + rotl(tj, j)) & MASK32, 7)
        ss2 = (ss1 ^ rotl(a, 12)) & MASK32
        ff = j < 16 ? (a ^ b ^ c) & MASK32 : ((a & b) | (a & c) | (b & c)) & MASK32
        gg = j < 16 ? (e ^ f ^ g) & MASK32 : ((e & f) | ((~e & MASK32) & g)) & MASK32
        tt1 = (ff + d + ss2 + ((w[j] ^ w[j + 4]) & MASK32)) & MASK32
        tt2 = (gg + hh + ss1 + w[j]) & MASK32
        d = c
        c = rotl(b, 9)
        b = a
        a = tt1
        hh = g
        g = rotl(f, 19)
        f = e
        e = p0(tt2)
      end
      h[0] ^= a; h[1] ^= b; h[2] ^= c; h[3] ^= d
      h[4] ^= e; h[5] ^= f; h[6] ^= g; h[7] ^= hh
    end
    h.pack("N8")
  end

  def hmac_sm3(key, data)
    k = key.b
    k = sm3(k) if k.bytesize > 64
    k = k.ljust(64, "\x00".b)
    ipad = k.bytes.map { |b| b ^ 0x36 }.pack("C*")
    opad = k.bytes.map { |b| b ^ 0x5c }.pack("C*")
    sm3(opad + sm3(ipad + data.b))
  end

  def load_env_file(path)
    out = {}
    return out unless path && File.file?(path)

    File.foreach(path) do |raw|
      line = raw.strip.sub(/\Aexport\s+/, "")
      next if line.empty? || line.start_with?("#")
      next unless line.include?("=")

      k, v = line.split("=", 2)
      out[k.strip] = v.strip.gsub(/\A["']|["']\z/, "")
    end
    out
  end

  def load_config
    env_path = ENV["NEZHA_ENV"] || File.join(Dir.home, ".nezha", "admin.env")
    file_cfg = load_env_file(env_path)
    pick = ->(k, fb = "") { (ENV[k] && !ENV[k].empty?) ? ENV[k] : (file_cfg[k] && !file_cfg[k].empty? ? file_cfg[k] : fb) }

    socket_path = pick.call("NEZHA_SOCKET", File.join(Dir.home, ".nezha", "nezha.sock"))
    dev_id = pick.call("NEZHA_DEV_ID", "")
    cap_id = pick.call("NEZHA_CAP_ID", pick.call("NEZHA_ADMIN_ID", ""))
    cap_key_hex = pick.call("NEZHA_CAP_KEY", pick.call("NEZHA_ADMIN_KEY", ""))
    raise "missing NEZHA_CAP_ID/NEZHA_CAP_KEY (or ~/.nezha/admin.env)" if cap_id.empty? || cap_key_hex.empty?

    {
      socket_path: socket_path,
      auth_type: dev_id.empty? ? 1 : 2,
      principal: dev_id.empty? ? "admin" : dev_id,
      cap_id: cap_id,
      cap_key: [cap_key_hex].pack("H*")
    }
  end

  def tlv(tag, val)
    v = val.b
    [tag, v.bytesize].pack("n2") + v
  end

  def parse_key_version(spec)
    idx = spec.rindex(".")
    return [spec, nil] unless idx

    name = spec[0...idx]
    ver_str = spec[(idx + 1)..].sub(/\Av/, "")
    raise "invalid key.version: #{spec}" unless name && !name.empty? && ver_str.match?(/\A[1-9]\d*\z/)

    [name, ver_str.to_i]
  end

  def read_exact(sock, n)
    buf = +"".b
    while buf.bytesize < n
      chunk = sock.read(n - buf.bytesize)
      raise EOFError, "unexpected EOF from vault" unless chunk && !chunk.empty?

      buf << chunk
    end
    buf
  end

  def get_secret(key_spec, cfg = load_config)
    name, version = parse_key_version(key_spec)
    body = tlv(TAG_NAME, name)
    flags = 0
    if version
      flags = FLAG_EXPLICIT_VERSION
      body << tlv(TAG_VERSION, [version].pack("N"))
    end

    principal = cfg[:principal].b
    cap_id = cfg[:cap_id].b
    auth_len = 40 + principal.bytesize + cap_id.bytesize
    nonce = SecureRandom.random_bytes(16)
    header = [REQ_MAGIC, 1, OP_SECRET_GET, flags, body.bytesize, auth_len, 1, Time.now.to_i].pack("NCCnNNQ>Q>") + nonce
    prefix = [cfg[:auth_type], 1, principal.bytesize, cap_id.bytesize, 0].pack("CCn3")
    mac = hmac_sm3(cfg[:cap_key], header + prefix + principal + cap_id + body)
    frame = header + prefix + mac + principal + cap_id + body

    UNIXSocket.open(cfg[:socket_path]) do |sock|
      sock.write(frame)
      rh = read_exact(sock, 32)
      magic, _proto, status, _rflags, blen, _resv, _rid, _aseq = rh.unpack("NCCnNNQ>Q>")
      raise "bad response magic" unless magic == RESP_MAGIC
      raise "vault error status=#{status}" unless status == 0

      rbody = read_exact(sock, blen)
      off = 0
      val = nil
      ver = 0
      while off + 4 <= rbody.bytesize
        tag, len = rbody.byteslice(off, 4).unpack("n2")
        slice = rbody.byteslice(off + 4, len)
        val = slice if tag == TAG_VALUE
        ver = slice.unpack1("N") if tag == TAG_VERSION && len == 4
        off += 4 + len
      end
      raise "missing TAG_VALUE in response" unless val

      [val, ver]
    end
  end
end

if $PROGRAM_NAME == __FILE__
  raw = ARGV.include?("--raw")
  key_spec = ARGV.find { |a| !a.start_with?("-") } || "testing"
  begin
    val, ver = NezhaClient.get_secret(key_spec)
    if raw
      $stdout.binmode
      $stdout.write(val)
    else
      puts "[ruby] #{key_spec} (v#{ver}) = #{val}"
    end
  rescue StandardError => e
    warn "[ruby] error: #{e.message}"
    exit 1
  end
end

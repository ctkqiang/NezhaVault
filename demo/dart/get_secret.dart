// NezhaVault 零依赖 Dart / Flutter 原始二进制帧客户端示例。
// 仅使用 Dart 标准库（dart:io / dart:convert / dart:math / dart:typed_data），内置 SM3 与 HMAC-SM3。
//
// 用法：
//   dart run demo/dart/get_secret.dart testing
//   dart run demo/dart/get_secret.dart testing.1
//   NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> dart run demo/dart/get_secret.dart prod_api.1 --raw

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

const int _reqMagic = 0x4E5A5631;
const int _respMagic = 0x4E5A5231;
const int _opSecretGet = 0x11;
const int _tagName = 0x0001;
const int _tagValue = 0x0002;
const int _tagVersion = 0x0003;
const int _flagExplicitVersion = 0x0001;
const int _mask32 = 0xFFFFFFFF;

int _rotl(int x, int n) {
  final s = n & 31;
  final v = x & _mask32;
  return (((v << s) & _mask32) | (v >> (32 - s))) & _mask32;
}

int _p0(int x) => (x ^ _rotl(x, 9) ^ _rotl(x, 17)) & _mask32;
int _p1(int x) => (x ^ _rotl(x, 15) ^ _rotl(x, 23)) & _mask32;

Uint8List sm3(Uint8List data) {
  final h = Uint32List.fromList([
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
  ]);
  final bitLen = data.length * 8;
  final padLen = ((56 - ((data.length + 1) % 64)) + 64) % 64;
  final msg = Uint8List(data.length + 1 + padLen + 8);
  msg.setRange(0, data.length, data);
  msg[data.length] = 0x80;
  final bd = ByteData.sublistView(msg);
  bd.setUint64(msg.length - 8, bitLen, Endian.big);

  final w = Uint32List(68);
  for (var off = 0; off < msg.length; off += 64) {
    for (var i = 0; i < 16; i++) {
      w[i] = bd.getUint32(off + i * 4, Endian.big);
    }
    for (var j = 16; j < 68; j++) {
      w[j] = (_p1((w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15)) & _mask32) ^
              _rotl(w[j - 13], 7) ^
              w[j - 6]) &
          _mask32;
    }
    var a = h[0], b = h[1], c = h[2], d = h[3];
    var e = h[4], f = h[5], g = h[6], hh = h[7];
    for (var j = 0; j < 64; j++) {
      final tj = j < 16 ? 0x79cc4519 : 0x7a879d8a;
      final ss1 = _rotl((_rotl(a, 12) + e + _rotl(tj, j)) & _mask32, 7);
      final ss2 = (ss1 ^ _rotl(a, 12)) & _mask32;
      final ff = j < 16
          ? (a ^ b ^ c) & _mask32
          : ((a & b) | (a & c) | (b & c)) & _mask32;
      final gg = j < 16
          ? (e ^ f ^ g) & _mask32
          : ((e & f) | ((~e & _mask32) & g)) & _mask32;
      final tt1 = (ff + d + ss2 + ((w[j] ^ w[j + 4]) & _mask32)) & _mask32;
      final tt2 = (gg + hh + ss1 + w[j]) & _mask32;
      d = c;
      c = _rotl(b, 9);
      b = a;
      a = tt1;
      hh = g;
      g = _rotl(f, 19);
      f = e;
      e = _p0(tt2);
    }
    h[0] = (h[0] ^ a) & _mask32;
    h[1] = (h[1] ^ b) & _mask32;
    h[2] = (h[2] ^ c) & _mask32;
    h[3] = (h[3] ^ d) & _mask32;
    h[4] = (h[4] ^ e) & _mask32;
    h[5] = (h[5] ^ f) & _mask32;
    h[6] = (h[6] ^ g) & _mask32;
    h[7] = (h[7] ^ hh) & _mask32;
  }

  final out = Uint8List(32);
  final obd = ByteData.sublistView(out);
  for (var i = 0; i < 8; i++) {
    obd.setUint32(i * 4, h[i], Endian.big);
  }
  return out;
}

Uint8List hmacSm3(Uint8List key, Uint8List data) {
  var k = key.length > 64 ? sm3(key) : key;
  final ipad = Uint8List(64)..fillRange(0, 64, 0x36);
  final opad = Uint8List(64)..fillRange(0, 64, 0x5c);
  for (var i = 0; i < k.length; i++) {
    ipad[i] ^= k[i];
    opad[i] ^= k[i];
  }
  final inner = BytesBuilder(copy: false)
    ..add(ipad)
    ..add(data);
  final outer = BytesBuilder(copy: false)
    ..add(opad)
    ..add(sm3(inner.toBytes()));
  return sm3(outer.toBytes());
}

Uint8List _hexDecode(String s) {
  if (s.length.isOdd) throw FormatException('odd hex length');
  final out = Uint8List(s.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(s.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

Uint8List _tlv(int tag, List<int> val) {
  final out = Uint8List(4 + val.length);
  final bd = ByteData.sublistView(out);
  bd.setUint16(0, tag, Endian.big);
  bd.setUint16(2, val.length, Endian.big);
  out.setRange(4, out.length, val);
  return out;
}

Map<String, String> _loadEnvFile(String path) {
  final out = <String, String>{};
  final file = File(path);
  if (!file.existsSync()) return out;
  for (final raw in file.readAsLinesSync()) {
    var line = raw.trim();
    if (line.startsWith('export ')) line = line.substring(7).trim();
    if (line.isEmpty || line.startsWith('#')) continue;
    final eq = line.indexOf('=');
    if (eq < 0) continue;
    final k = line.substring(0, eq).trim();
    var v = line.substring(eq + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) ||
        (v.startsWith("'") && v.endsWith("'"))) {
      v = v.substring(1, v.length - 1);
    }
    out[k] = v;
  }
  return out;
}

class NezhaConfig {
  final String socketPath;
  final int authType;
  final String principal;
  final String capId;
  final Uint8List capKey;

  NezhaConfig({
    required this.socketPath,
    required this.authType,
    required this.principal,
    required this.capId,
    required this.capKey,
  });

  factory NezhaConfig.fromEnv() {
    final env = Platform.environment;
    final home = env['HOME'] ?? '';
    final envFile = env['NEZHA_ENV'] ?? '$home/.nezha/admin.env';
    final fileCfg = _loadEnvFile(envFile);
    String pick(String k, [String fb = '']) {
      final v = env[k];
      if (v != null && v.isNotEmpty) return v;
      final fv = fileCfg[k];
      if (fv != null && fv.isNotEmpty) return fv;
      return fb;
    }

    final sock = pick('NEZHA_SOCKET', '$home/.nezha/nezha.sock');
    final devId = pick('NEZHA_DEV_ID');
    final capId = pick('NEZHA_CAP_ID', pick('NEZHA_ADMIN_ID'));
    final capKeyHex = pick('NEZHA_CAP_KEY', pick('NEZHA_ADMIN_KEY'));
    if (capId.isEmpty || capKeyHex.isEmpty) {
      throw StateError('missing NEZHA_CAP_ID/NEZHA_CAP_KEY (or ~/.nezha/admin.env)');
    }
    return NezhaConfig(
      socketPath: sock,
      authType: devId.isEmpty ? 1 : 2,
      principal: devId.isEmpty ? 'admin' : devId,
      capId: capId,
      capKey: _hexDecode(capKeyHex),
    );
  }
}

class SecretResult {
  final Uint8List value;
  final int version;
  SecretResult(this.value, this.version);
}

Future<SecretResult> getSecret(String keySpec, [NezhaConfig? config]) async {
  final cfg = config ?? NezhaConfig.fromEnv();
  var name = keySpec;
  int? version;
  final dot = keySpec.lastIndexOf('.');
  if (dot >= 0) {
    name = keySpec.substring(0, dot);
    var vStr = keySpec.substring(dot + 1);
    if (vStr.startsWith('v')) vStr = vStr.substring(1);
    version = int.tryParse(vStr);
    if (name.isEmpty || version == null || version <= 0) {
      throw ArgumentError('invalid key.version: $keySpec');
    }
  }

  final bodyBuilder = BytesBuilder(copy: false)
    ..add(_tlv(_tagName, utf8.encode(name)));
  var flags = 0;
  if (version != null) {
    flags = _flagExplicitVersion;
    final vb = Uint8List(4);
    ByteData.sublistView(vb).setUint32(0, version, Endian.big);
    bodyBuilder.add(_tlv(_tagVersion, vb));
  }
  final body = bodyBuilder.toBytes();
  final principalBytes = utf8.encode(cfg.principal);
  final capIdBytes = utf8.encode(cfg.capId);
  final authLen = 40 + principalBytes.length + capIdBytes.length;

  final header = Uint8List(48);
  final hbd = ByteData.sublistView(header);
  hbd.setUint32(0, _reqMagic, Endian.big);
  header[4] = 1;
  header[5] = _opSecretGet;
  hbd.setUint16(6, flags, Endian.big);
  hbd.setUint32(8, body.length, Endian.big);
  hbd.setUint32(12, authLen, Endian.big);
  hbd.setUint64(16, 1, Endian.big);
  hbd.setUint64(24, DateTime.now().millisecondsSinceEpoch ~/ 1000, Endian.big);
  final rng = Random.secure();
  for (var i = 0; i < 16; i++) {
    header[32 + i] = rng.nextInt(256);
  }

  final prefix = Uint8List(8);
  final pbd = ByteData.sublistView(prefix);
  prefix[0] = cfg.authType;
  prefix[1] = 1;
  pbd.setUint16(2, principalBytes.length, Endian.big);
  pbd.setUint16(4, capIdBytes.length, Endian.big);
  pbd.setUint16(6, 0, Endian.big);

  final macInput = BytesBuilder(copy: false)
    ..add(header)
    ..add(prefix)
    ..add(principalBytes)
    ..add(capIdBytes)
    ..add(body);
  final mac = hmacSm3(cfg.capKey, macInput.toBytes());

  final frame = BytesBuilder(copy: false)
    ..add(header)
    ..add(prefix)
    ..add(mac)
    ..add(principalBytes)
    ..add(capIdBytes)
    ..add(body);

  final addr = InternetAddress(cfg.socketPath, type: InternetAddressType.unix);
  final socket = await Socket.connect(addr, 0, timeout: const Duration(seconds: 5));
  final rx = <int>[];
  final completer = Completer<Uint8List>();

  socket.listen(
    (chunk) {
      rx.addAll(chunk);
      if (rx.length >= 32) {
        final blen = (rx[8] << 24) | (rx[9] << 16) | (rx[10] << 8) | rx[11];
        if (rx.length >= 32 + blen && !completer.isCompleted) {
          completer.complete(Uint8List.fromList(rx));
          socket.destroy();
        }
      }
    },
    onError: (Object e) {
      if (!completer.isCompleted) completer.completeError(e);
    },
    onDone: () {
      if (!completer.isCompleted) {
        completer.completeError(StateError('unexpected EOF from vault'));
      }
    },
  );

  socket.add(frame.toBytes());
  await socket.flush();

  final resp = await completer.future.timeout(const Duration(seconds: 5));
  final rbd = ByteData.sublistView(resp);
  if (rbd.getUint32(0, Endian.big) != _respMagic) {
    throw StateError('bad response magic');
  }
  final status = resp[5];
  if (status != 0) {
    throw StateError('vault error status=$status');
  }
  final blen = rbd.getUint32(8, Endian.big);
  var off = 32;
  final end = 32 + blen;
  Uint8List? val;
  var ver = 0;
  while (off + 4 <= end) {
    final tag = rbd.getUint16(off, Endian.big);
    final len = rbd.getUint16(off + 2, Endian.big);
    final slice = Uint8List.sublistView(resp, off + 4, off + 4 + len);
    if (tag == _tagValue) val = Uint8List.fromList(slice);
    if (tag == _tagVersion && len == 4) {
      ver = ByteData.sublistView(slice).getUint32(0, Endian.big);
    }
    off += 4 + len;
  }
  if (val == null) throw StateError('missing TAG_VALUE in response');
  return SecretResult(val, ver);
}

Future<void> main(List<String> args) async {
  final raw = args.contains('--raw');
  final keySpec = args.firstWhere((a) => !a.startsWith('-'), orElse: () => 'testing');
  try {
    final res = await getSecret(keySpec);
    if (raw) {
      stdout.add(res.value);
      await stdout.flush();
    } else {
      stdout.writeln('[dart] $keySpec (v${res.version}) = ${utf8.decode(res.value)}');
    }
  } catch (e) {
    stderr.writeln('[dart] error: $e');
    exit(1);
  }
}

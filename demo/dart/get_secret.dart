// NezhaVault Dart / Flutter 极简读取示例（调用 nezha-admin，零依赖）。
// 用法：dart run demo/dart/get_secret.dart testing | testing.1 [--raw]

import 'dart:io';

final String _bin = Platform.environment['NEZHA_ADMIN_BIN'] ?? 'nezha-admin';

Future<String> getSecret(String key) async {
  final res = await Process.run(_bin, ['get', key, '--raw']);
  if (res.exitCode != 0) throw StateError('${res.stderr}'.trim());
  return res.stdout as String;
}

Future<void> main(List<String> args) async {
  final raw = args.contains('--raw');
  final key = args.firstWhere((a) => !a.startsWith('-'), orElse: () => 'testing');
  final val = await getSecret(key);
  stdout.write(raw ? val : '[dart] $key = $val\n');
}

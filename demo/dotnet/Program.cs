// NezhaVault .NET (C#) 极简读取示例（调用 nezha-admin，零依赖）。
// 用法：dotnet run --project demo/dotnet -- testing | testing.1 [--raw]

using System.Diagnostics;

static string GetSecret(string key)
{
    var bin = Environment.GetEnvironmentVariable("NEZHA_ADMIN_BIN");
    if (string.IsNullOrEmpty(bin)) bin = "nezha-admin";
    var psi = new ProcessStartInfo(bin) { RedirectStandardOutput = true, RedirectStandardError = true };
    psi.ArgumentList.Add("get");
    psi.ArgumentList.Add(key);
    psi.ArgumentList.Add("--raw");
    using var proc = Process.Start(psi)!;
    var stdout = proc.StandardOutput.ReadToEnd();
    var stderr = proc.StandardError.ReadToEnd();
    proc.WaitForExit();
    if (proc.ExitCode != 0) throw new Exception(stderr.Trim());
    return stdout;
}

bool raw = args.Contains("--raw");
string key = args.FirstOrDefault(a => !a.StartsWith('-')) ?? "testing";
string val = GetSecret(key);
if (raw) Console.Write(val);
else Console.WriteLine($"[dotnet] {key} = {val}");

// NezhaVault 零依赖 .NET 8 (C#) 原始二进制帧客户端示例（无任何 NuGet 包）。
// 仅使用 .NET 标准库（UnixDomainSocketEndPoint + RandomNumberGenerator），内置 SM3 与 HMAC-SM3。
//
// 用法：
//   dotnet run --project demo/dotnet -- testing
//   dotnet run --project demo/dotnet -- testing.1
//   NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> dotnet run --project demo/dotnet -- prod_api.1 --raw

using System.Buffers.Binary;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

const uint ReqMagic = 0x4E5A5631;
const uint RespMagic = 0x4E5A5231;
const byte OpSecretGet = 0x11;
const ushort TagName = 0x0001;
const ushort TagValue = 0x0002;
const ushort TagVersion = 0x0003;
const ushort FlagExplicit = 0x0001;

static uint Rotl(uint x, int n) => BitOperations.RotateLeft(x, n & 31);
static uint P0(uint x) => x ^ Rotl(x, 9) ^ Rotl(x, 17);
static uint P1(uint x) => x ^ Rotl(x, 15) ^ Rotl(x, 23);

static byte[] Sm3(ReadOnlySpan<byte> data)
{
    uint[] h = [
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    ];
    int pad = ((56 - ((data.Length + 1) % 64)) + 64) % 64;
    byte[] msg = new byte[data.Length + 1 + pad + 8];
    data.CopyTo(msg);
    msg[data.Length] = 0x80;
    BinaryPrimitives.WriteUInt64BigEndian(msg.AsSpan(msg.Length - 8), (ulong)data.Length * 8UL);

    uint[] w = new uint[68];
    for (int off = 0; off < msg.Length; off += 64)
    {
        for (int i = 0; i < 16; i++)
            w[i] = BinaryPrimitives.ReadUInt32BigEndian(msg.AsSpan(off + i * 4, 4));
        for (int j = 16; j < 68; j++)
            w[j] = P1(w[j - 16] ^ w[j - 9] ^ Rotl(w[j - 3], 15)) ^ Rotl(w[j - 13], 7) ^ w[j - 6];

        uint a = h[0], b = h[1], c = h[2], d = h[3];
        uint e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int j = 0; j < 64; j++)
        {
            uint tj = j < 16 ? 0x79cc4519u : 0x7a879d8au;
            uint ss1 = Rotl(Rotl(a, 12) + e + Rotl(tj, j), 7);
            uint ss2 = ss1 ^ Rotl(a, 12);
            uint ff = j < 16 ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
            uint gg = j < 16 ? (e ^ f ^ g) : ((e & f) | (~e & g));
            uint tt1 = ff + d + ss2 + (w[j] ^ w[j + 4]);
            uint tt2 = gg + hh + ss1 + w[j];
            d = c; c = Rotl(b, 9); b = a; a = tt1;
            hh = g; g = Rotl(f, 19); f = e; e = P0(tt2);
        }
        h[0] ^= a; h[1] ^= b; h[2] ^= c; h[3] ^= d;
        h[4] ^= e; h[5] ^= f; h[6] ^= g; h[7] ^= hh;
    }
    byte[] outBuf = new byte[32];
    for (int i = 0; i < 8; i++)
        BinaryPrimitives.WriteUInt32BigEndian(outBuf.AsSpan(i * 4, 4), h[i]);
    return outBuf;
}

static byte[] HmacSm3(byte[] key, byte[] data)
{
    byte[] k = new byte[64];
    if (key.Length > 64) Sm3(key).CopyTo(k, 0);
    else key.CopyTo(k, 0);
    byte[] inner = new byte[64 + data.Length];
    byte[] outer = new byte[96];
    for (int i = 0; i < 64; i++)
    {
        inner[i] = (byte)(k[i] ^ 0x36);
        outer[i] = (byte)(k[i] ^ 0x5c);
    }
    data.CopyTo(inner, 64);
    Sm3(inner).CopyTo(outer, 64);
    return Sm3(outer);
}

static Dictionary<string, string> LoadEnvFile(string path)
{
    var m = new Dictionary<string, string>();
    if (!File.Exists(path)) return m;
    foreach (var raw in File.ReadAllLines(path))
    {
        var line = raw.Trim();
        if (line.StartsWith("export ")) line = line[7..].Trim();
        if (line.Length == 0 || line.StartsWith('#')) continue;
        int eq = line.IndexOf('=');
        if (eq < 0) continue;
        string k = line[..eq].Trim();
        string v = line[(eq + 1)..].Trim().Trim('"', '\'');
        m[k] = v;
    }
    return m;
}

static byte[] Tlv(ushort tag, ReadOnlySpan<byte> val)
{
    byte[] b = new byte[4 + val.Length];
    BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(0, 2), tag);
    BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2, 2), (ushort)val.Length);
    val.CopyTo(b.AsSpan(4));
    return b;
}

static void ReadExact(NetworkStream ns, byte[] dst)
{
    int got = 0;
    while (got < dst.Length)
    {
        int r = ns.Read(dst, got, dst.Length - got);
        if (r <= 0) throw new EndOfStreamException("unexpected EOF from vault");
        got += r;
    }
}

bool raw = args.Contains("--raw");
string keySpec = args.FirstOrDefault(a => !a.StartsWith('-')) ?? "testing";

try
{
    string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    string envPath = Environment.GetEnvironmentVariable("NEZHA_ENV") ?? "";
    if (string.IsNullOrEmpty(envPath)) envPath = Path.Combine(home, ".nezha", "admin.env");
    var fcfg = LoadEnvFile(envPath);

    string Pick(string k, string fb = "")
    {
        var ev = Environment.GetEnvironmentVariable(k);
        if (!string.IsNullOrEmpty(ev)) return ev;
        if (fcfg.TryGetValue(k, out var fv) && !string.IsNullOrEmpty(fv)) return fv;
        return fb;
    }

    string sockPath = Pick("NEZHA_SOCKET", Path.Combine(home, ".nezha", "nezha.sock"));
    string devId = Pick("NEZHA_DEV_ID");
    string capId = Pick("NEZHA_CAP_ID", Pick("NEZHA_ADMIN_ID"));
    string capKeyHex = Pick("NEZHA_CAP_KEY", Pick("NEZHA_ADMIN_KEY"));
    if (string.IsNullOrEmpty(capId) || string.IsNullOrEmpty(capKeyHex))
        throw new InvalidOperationException("missing NEZHA_CAP_ID/NEZHA_CAP_KEY");

    byte[] capKey = Convert.FromHexString(capKeyHex);
    byte authType = string.IsNullOrEmpty(devId) ? (byte)1 : (byte)2;
    byte[] principal = Encoding.UTF8.GetBytes(string.IsNullOrEmpty(devId) ? "admin" : devId);
    byte[] capIdBytes = Encoding.UTF8.GetBytes(capId);

    string name = keySpec;
    uint? version = null;
    int dot = keySpec.LastIndexOf('.');
    if (dot >= 0)
    {
        name = keySpec[..dot];
        string vs = keySpec[(dot + 1)..];
        if (vs.StartsWith('v')) vs = vs[1..];
        if (name.Length == 0 || !uint.TryParse(vs, out uint parsed) || parsed == 0)
            throw new ArgumentException($"invalid key.version: {keySpec}");
        version = parsed;
    }

    using var bodyMs = new MemoryStream();
    bodyMs.Write(Tlv(TagName, Encoding.UTF8.GetBytes(name)));
    ushort flags = 0;
    if (version.HasValue)
    {
        flags = FlagExplicit;
        byte[] vb = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(vb, version.Value);
        bodyMs.Write(Tlv(TagVersion, vb));
    }
    byte[] body = bodyMs.ToArray();
    uint authLen = (uint)(40 + principal.Length + capIdBytes.Length);

    byte[] hdr = new byte[48];
    BinaryPrimitives.WriteUInt32BigEndian(hdr.AsSpan(0, 4), ReqMagic);
    hdr[4] = 1;
    hdr[5] = OpSecretGet;
    BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(6, 2), flags);
    BinaryPrimitives.WriteUInt32BigEndian(hdr.AsSpan(8, 4), (uint)body.Length);
    BinaryPrimitives.WriteUInt32BigEndian(hdr.AsSpan(12, 4), authLen);
    BinaryPrimitives.WriteUInt64BigEndian(hdr.AsSpan(16, 8), 1UL);
    BinaryPrimitives.WriteUInt64BigEndian(hdr.AsSpan(24, 8), (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    RandomNumberGenerator.Fill(hdr.AsSpan(32, 16));

    byte[] prefix = new byte[8];
    prefix[0] = authType;
    prefix[1] = 1;
    BinaryPrimitives.WriteUInt16BigEndian(prefix.AsSpan(2, 2), (ushort)principal.Length);
    BinaryPrimitives.WriteUInt16BigEndian(prefix.AsSpan(4, 2), (ushort)capIdBytes.Length);

    using var trMs = new MemoryStream();
    trMs.Write(hdr); trMs.Write(prefix); trMs.Write(principal); trMs.Write(capIdBytes); trMs.Write(body);
    byte[] mac = HmacSm3(capKey, trMs.ToArray());

    using var frameMs = new MemoryStream();
    frameMs.Write(hdr); frameMs.Write(prefix); frameMs.Write(mac);
    frameMs.Write(principal); frameMs.Write(capIdBytes); frameMs.Write(body);

    using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
    sock.ReceiveTimeout = 5000;
    sock.SendTimeout = 5000;
    sock.Connect(new UnixDomainSocketEndPoint(sockPath));
    using var ns = new NetworkStream(sock, ownsSocket: false);
    ns.Write(frameMs.ToArray());

    byte[] rh = new byte[32];
    ReadExact(ns, rh);
    if (BinaryPrimitives.ReadUInt32BigEndian(rh.AsSpan(0, 4)) != RespMagic)
        throw new IOException("bad response magic");
    if (rh[5] != 0)
        throw new IOException($"vault error status={rh[5]}");
    uint rblen = BinaryPrimitives.ReadUInt32BigEndian(rh.AsSpan(8, 4));
    byte[] rbody = new byte[rblen];
    ReadExact(ns, rbody);

    byte[]? val = null;
    uint gotVer = 0;
    for (int off = 0; off + 4 <= rbody.Length;)
    {
        ushort tag = BinaryPrimitives.ReadUInt16BigEndian(rbody.AsSpan(off, 2));
        ushort len = BinaryPrimitives.ReadUInt16BigEndian(rbody.AsSpan(off + 2, 2));
        if (tag == TagValue) val = rbody.AsSpan(off + 4, len).ToArray();
        else if (tag == TagVersion && len == 4) gotVer = BinaryPrimitives.ReadUInt32BigEndian(rbody.AsSpan(off + 4, 4));
        off += 4 + len;
    }
    if (val is null) throw new IOException("missing TAG_VALUE");
    if (raw)
    {
        using var stdout = Console.OpenStandardOutput();
        stdout.Write(val);
    }
    else
    {
        Console.WriteLine($"[dotnet] {keySpec} (v{gotVer}) = {Encoding.UTF8.GetString(val)}");
    }
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[dotnet] error: {ex.Message}");
    return 1;
}

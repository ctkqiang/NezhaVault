// NezhaVault 可选 Go 原始二进制帧调用工具。
// 该工具不属于核心程序，只通过 Unix 套接字发送 NZV1 帧，并内置 SM3 与 HMAC-SM3 实现以完成管理员能力鉴权。
package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	maxFrame    = 8192
	respHdrSize = 32
	maxRespBody = maxFrame - respHdrSize
)

// 协议常量定义：请求与响应魔数、操作码、TLV 标签以及请求标志位。
// 所有数值与汇编核心 nezha.inc 中定义保持一致。
const (
	reqMagic  = 0x4E5A5631
	respMagic = 0x4E5A5231

	opHello          = 0x01
	opSecretPut      = 0x10
	opSecretGet      = 0x11
	opSecretInspect  = 0x12
	opSecretList     = 0x13
	opSecretDeprec   = 0x14
	opSecretActivate = 0x15
	opSecretRevoke   = 0x16
	opSecretDestroy  = 0x17
	opCapIssue       = 0x20
	opCapList        = 0x21
	opCapRevoke      = 0x22
	opCapRotate      = 0x23
	opCapInspect     = 0x24
	opAuditVerify    = 0x30
	opAuditTail      = 0x31
	opAuditHead      = 0x32
	opShutdown       = 0x7F

	tagName        = 0x0001
	tagValue       = 0x0002
	tagVersion     = 0x0003
	tagState       = 0x0004
	tagLast4       = 0x0005
	tagDigest      = 0x0006
	tagTimestamp   = 0x0007
	tagDevID       = 0x0008
	tagScopes      = 0x0009
	tagExpires     = 0x000A
	tagCapSecret   = 0x000B
	tagCapID       = 0x000C
	tagMsg         = 0x000D
	tagCount       = 0x000E
	tagRecord      = 0x000F
	tagAuditSeq    = 0x0010
	tagAuditHash   = 0x0011
	tagNamePrefix  = 0x0012
	tagProtoVer    = 0x0013
	tagVaultID     = 0x0014
	tagSuite       = 0x0015
	tagMaxFrame    = 0x0016
	tagMaxValue    = 0x0017
	tagIterations  = 0x0018
	tagCapKind     = 0x0019
	tagCreated     = 0x001A
	tagChanged     = 0x001B
	tagActiveVer   = 0x001C
	tagOpcode      = 0x001D
	tagDecision    = 0x001E
	tagReason      = 0x001F
	tagWho         = 0x0020
	tagFP          = 0x0021
	tagCapState    = 0x0022
	flagExplicit   = 0x0001
	flagCAS        = 0x0002
	flagDestroyAll = 0x0004
)

// SM3 使用的 32 位循环左移与置换辅助函数。
// rotl 实现按位循环左移，p0 与 p1 分别实现 SM3 规范中的两个线性置换。
func rotl(x uint32, n uint) uint32 { return bits.RotateLeft32(x, int(n&31)) }
func p0(x uint32) uint32           { return x ^ rotl(x, 9) ^ rotl(x, 17) }
func p1(x uint32) uint32           { return x ^ rotl(x, 15) ^ rotl(x, 23) }

// 计算输入字节串的 SM3 哈希并返回 32 字节摘要。
// 函数按标准完成填充、消息字扩展与 64 轮压缩，用于能力鉴权中的 HMAC-SM3。
func sm3Sum(data []byte) [32]byte {
	h := [8]uint32{
		0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
		0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
	}
	msg := make([]byte, len(data))
	copy(msg, data)
	bitLen := uint64(len(data)) * 8
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0)
	}
	var lb [8]byte
	binary.BigEndian.PutUint64(lb[:], bitLen)
	msg = append(msg, lb[:]...)
	var w [68]uint32
	for off := 0; off < len(msg); off += 64 {
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint32(msg[off+4*i:])
		}
		for j := 16; j < 68; j++ {
			w[j] = p1(w[j-16]^w[j-9]^rotl(w[j-3], 15)) ^ rotl(w[j-13], 7) ^ w[j-6]
		}
		a, b, c, d := h[0], h[1], h[2], h[3]
		e, f, g, hh := h[4], h[5], h[6], h[7]
		for j := 0; j < 64; j++ {
			var tj uint32 = 0x79cc4519
			if j >= 16 {
				tj = 0x7a879d8a
			}
			ss1 := rotl(rotl(a, 12)+e+rotl(tj, uint(j)), 7)
			ss2 := ss1 ^ rotl(a, 12)
			var ff, gg uint32
			if j < 16 {
				ff = a ^ b ^ c
				gg = e ^ f ^ g
			} else {
				ff = (a & b) | (a & c) | (b & c)
				gg = (e & f) | (^e & g)
			}
			tt1 := ff + d + ss2 + (w[j] ^ w[j+4])
			tt2 := gg + hh + ss1 + w[j]
			d = c
			c = rotl(b, 9)
			b = a
			a = tt1
			hh = g
			g = rotl(f, 19)
			f = e
			e = p0(tt2)
		}
		h[0] ^= a
		h[1] ^= b
		h[2] ^= c
		h[3] ^= d
		h[4] ^= e
		h[5] ^= f
		h[6] ^= g
		h[7] ^= hh
	}
	var out [32]byte
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint32(out[4*i:], h[i])
	}
	return out
}

// 按照 HMAC 构造计算 SM3 消息认证码。
// 密钥长度超过 64 字节时先压缩，否则补零到块长，然后分别使用 ipad 与 opad 计算内部和外部摘要。
func hmacSM3(key, msg []byte) [32]byte {
	var k [64]byte
	if len(key) > 64 {
		s := sm3Sum(key)
		copy(k[:], s[:])
	} else {
		copy(k[:], key)
	}
	var ipad, opad [64]byte
	for i := 0; i < 64; i++ {
		ipad[i] = k[i] ^ 0x36
		opad[i] = k[i] ^ 0x5c
	}
	inner := sm3Sum(append(ipad[:], msg...))
	return sm3Sum(append(opad[:], inner[:]...))
}

// 把标签与值编码为 4 字节头加载荷的 TLV 字节串。
// 标签和长度均按大端序写入，供请求体构造与响应解析使用。
func tlv(tag uint16, val []byte) []byte {
	if len(val) > 65535 {
		fmt.Fprintf(os.Stderr, "tlv 0x%04x value too large (%d bytes)\n", tag, len(val))
		os.Exit(2)
	}
	b := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(b[0:2], tag)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(val)))
	copy(b[4:], val)
	return b
}

// 把 32 位整数按大端序编码为 4 字节后包装成 TLV。
// 用于版本号、权限位与计数等字段的请求体构造。
func tlvU32(tag uint16, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return tlv(tag, b[:])
}

// 把 64 位整数按大端序编码为 8 字节后包装成 TLV。
// 用于时间戳、能力有效期与审计起始序号等字段。
func tlvU64(tag uint16, v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return tlv(tag, b[:])
}

// 表示解析出的单个 TLV 标签与值字节。
// parseTLVs 会按顺序解析响应体并返回该结构切片。
type tlvPair struct {
	tag uint16
	val []byte
}

// 解析完整响应 TLV 序列。
// 每项读取标签与长度后复制值字节，遇到截断头部或截断值返回错误。
func parseTLVs(b []byte) ([]tlvPair, error) {
	var out []tlvPair
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("truncated tlv header")
		}
		tag := binary.BigEndian.Uint16(b[0:2])
		l := int(binary.BigEndian.Uint16(b[2:4]))
		b = b[4:]
		if l > len(b) {
			return nil, errors.New("truncated tlv value")
		}
		val := make([]byte, l)
		copy(val, b[:l])
		out = append(out, tlvPair{tag, val})
		b = b[l:]
	}
	return out, nil
}

// 保存单条套接字连接与能力认证信息的客户端状态。
// client 记录自增请求编号，支持管理员与开发者能力鉴权。
type client struct {
	conn      net.Conn
	rid       uint64
	authType  byte
	principal string
	capID     string
	capKey    []byte
	hasAuth   bool
	verbose   bool
}

// 发送一个 NZV1 请求帧并读取完整响应。
// 函数为认证请求构造前缀、主体、能力编号与能力密钥的 HMAC-SM3 签名，解析响应头与 TLV 响应体，并校验响应魔数、协议版本、边界与请求编号回显。
func (c *client) call(op byte, body []byte, flags uint16) (byte, []tlvPair, uint64, error) {
	c.rid++
	var authBlock []byte
	authLen := 0
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return 0, nil, 0, err
	}
	ts := uint64(time.Now().Unix())
	var header [48]byte
	binary.BigEndian.PutUint32(header[0:4], reqMagic)
	header[4] = 1
	header[5] = op
	binary.BigEndian.PutUint16(header[6:8], flags)
	binary.BigEndian.PutUint32(header[8:12], uint32(len(body)))
	if c.hasAuth && op != opHello {
		principal := []byte(c.principal)
		keyid := []byte(c.capID)
		authLen = 40 + len(principal) + len(keyid)
	}
	if 48+authLen+len(body) > maxFrame {
		return 0, nil, 0, fmt.Errorf("request frame too large: %d > %d", 48+authLen+len(body), maxFrame)
	}
	binary.BigEndian.PutUint32(header[12:16], uint32(authLen))
	binary.BigEndian.PutUint64(header[16:24], c.rid)
	binary.BigEndian.PutUint64(header[24:32], ts)
	copy(header[32:48], nonce[:])
	if authLen > 0 {
		principal := []byte(c.principal)
		keyid := []byte(c.capID)
		block := make([]byte, 40+len(principal)+len(keyid))
		block[0] = c.authType
		block[1] = 1
		binary.BigEndian.PutUint16(block[2:4], uint16(len(principal)))
		binary.BigEndian.PutUint16(block[4:6], uint16(len(keyid)))
		copy(block[40:], principal)
		copy(block[40+len(principal):], keyid)
		transcript := make([]byte, 0, 48+8+len(principal)+len(keyid)+len(body))
		transcript = append(transcript, header[:]...)
		transcript = append(transcript, block[0:8]...)
		transcript = append(transcript, principal...)
		transcript = append(transcript, keyid...)
		transcript = append(transcript, body...)
		mac := hmacSM3(c.capKey, transcript)
		copy(block[8:40], mac[:])
		authBlock = block
	}
	frame := make([]byte, 0, 48+len(authBlock)+len(body))
	frame = append(frame, header[:]...)
	frame = append(frame, authBlock...)
	frame = append(frame, body...)
	if err := c.conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return 0, nil, 0, err
	}
	if _, err := c.conn.Write(frame); err != nil {
		return 0, nil, 0, err
	}
	var rh [32]byte
	if _, err := io.ReadFull(c.conn, rh[:]); err != nil {
		return 0, nil, 0, err
	}
	if binary.BigEndian.Uint32(rh[0:4]) != respMagic {
		return 0, nil, 0, errors.New("bad response magic")
	}
	if rh[4] != 1 {
		return 0, nil, 0, fmt.Errorf("unsupported response proto version: %d", rh[4])
	}
	status := rh[5]
	blen := binary.BigEndian.Uint32(rh[8:12])
	if blen > maxRespBody {
		return 0, nil, 0, fmt.Errorf("response body too large: %d > %d", blen, maxRespBody)
	}
	rid := binary.BigEndian.Uint64(rh[16:24])
	aseq := binary.BigEndian.Uint64(rh[24:32])
	if rid != c.rid {
		return 0, nil, 0, fmt.Errorf("request id mismatch: got %d want %d", rid, c.rid)
	}
	rb := make([]byte, blen)
	if _, err := io.ReadFull(c.conn, rb); err != nil {
		return 0, nil, 0, err
	}
	tlvs, err := parseTLVs(rb)
	return status, tlvs, aseq, err
}

// 输出命令行用法与支持的操作命令列表。
// 列出全局参数、环境变量以及各子命令的选项说明。
func usage() {
	fmt.Fprintf(os.Stderr, `nezha-admin: raw-frame Go caller for NezhaVault
usage: nezha-admin [--socket PATH] [--admin-id|--cap-id ID] [--admin-key|--cap-key HEX] [--dev DEV_ID] [--verbose] <command> [args]
env:   NEZHA_SOCKET, NEZHA_ADMIN_ID/NEZHA_CAP_ID, NEZHA_ADMIN_KEY/NEZHA_CAP_KEY, NEZHA_DEV_ID (or auto-loaded from $NEZHA_ENV / ~/.nezha/admin.env)
commands (flags or positional shorthand both work):
  hello
  all [prefix] [--active]         | 彩色 TUI 表格总览新旧全部版本（值已脱敏 + 时间戳）
  put <name> <value>              | put --name N --value V [--cas N]
  get <name>[.<ver>] [--raw]      | get --name N [--version V] [--raw]  (e.g. get testing.1)
  inspect <name>                  | inspect --name N
  list [prefix]                   | list [--prefix P]
  deprecate <name>.<ver>          | deprecate <name> <ver>
  activate <name>.<ver>           | activate <name> <ver>
  revoke <name>.<ver>             | revoke <name> <ver>
  destroy <name>[.<ver>]          | destroy <name> [ver]
  cap-issue <dev> <scopes> [pref] | cap-issue --dev D --scopes read,list|HEX [--expires UNIX] [--prefix P]
  cap-list [dev]                  | cap-list [--dev D]
  cap-revoke <cap_id>             | cap-revoke --cap-id ID
  cap-rotate <cap_id>             | cap-rotate --cap-id ID
  cap-inspect <cap_id>            | cap-inspect --cap-id ID
  audit-head
  audit-verify
  audit-tail [--from SEQ] [--count N]
  shutdown
`)
}

// 从 key=value 文件加载默认配置（例如 ~/.nezha/admin.env）。
func loadEnvFile(path string) map[string]string {
	out := make(map[string]string)
	if path == "" {
		return out
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		out[k] = v
	}
	return out
}

// 支持十六进制权限掩码（0x0007 / 0007）或逗号分隔的易读权限名（如 read,inspect,list 或 all）。
func parseScopes(spec string) (uint32, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, errors.New("empty scopes")
	}
	named := map[string]uint32{
		"read":          0x0001,
		"inspect":       0x0002,
		"list":          0x0004,
		"write":         0x0008,
		"deprecate":     0x0010,
		"activate":      0x0020,
		"revoke":        0x0040,
		"destroy":       0x0080,
		"deprecated_ok": 0x0100,
		"cap_manage":    0x0200,
		"audit_read":    0x0400,
		"all":           0x07ff,
	}
	if strings.Contains(spec, ",") || named[strings.ToLower(spec)] != 0 {
		var mask uint32
		for _, tok := range strings.Split(spec, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok == "" {
				continue
			}
			bit, ok := named[tok]
			if !ok {
				return 0, fmt.Errorf("unknown scope name %q", tok)
			}
			mask |= bit
		}
		if mask == 0 {
			return 0, errors.New("scopes mask is zero")
		}
		return mask, nil
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(spec, "0x"), "0X")
	sc, err := strconv.ParseUint(clean, 16, 32)
	if err != nil {
		return 0, err
	}
	return uint32(sc), nil
}

// 收集已通过 flag.FlagSet 解析并显式设置的标志名集合。
func visitedFlags(fs *flag.FlagSet) map[string]bool {
	seen := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		seen[f.Name] = true
	})
	return seen
}

func requireUint32(name string, v uint64) uint32 {
	if v > 0xffffffff {
		fmt.Fprintf(os.Stderr, "--%s out of uint32 range: %d\n", name, v)
		os.Exit(2)
	}
	return uint32(v)
}

// 解析 "key.version" 语法（例如 testing.1、testing.2、testing.v3）。
// 由于合法密钥名不含 '.'，点号后的正整数可无歧义地表示显式版本号。
func splitNameVersion(raw string, ver uint64, hasVer bool) (string, uint64, bool, error) {
	idx := strings.LastIndexByte(raw, '.')
	if idx < 0 {
		return raw, ver, hasVer, nil
	}
	base := raw[:idx]
	suffix := strings.TrimPrefix(raw[idx+1:], "v")
	if base == "" || suffix == "" {
		return "", 0, false, fmt.Errorf("invalid key.version syntax %q (expected e.g. testing.1)", raw)
	}
	parsed, err := strconv.ParseUint(suffix, 10, 32)
	if err != nil || parsed == 0 {
		return "", 0, false, fmt.Errorf("invalid version in %q (expected positive integer, e.g. testing.1)", raw)
	}
	if hasVer {
		return "", 0, false, fmt.Errorf("version specified twice (%q and version %d)", raw, ver)
	}
	return base, parsed, true, nil
}

// 将子命令参数中的标志移到位置参数之前，使 "get api_key --raw" 与 "get --raw api_key" 都能正常解析。
func reorderFlags(args []string, boolFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(a, "=") && !boolFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

// 解析全局命令行参数与子命令参数，建立 Unix 套接字连接并调用对应协议操作。
// 支持 hello、秘密读写与状态操作、能力管理、审计查询及优雅关闭等命令。
func main() {
	envPath := os.Getenv("NEZHA_ENV")
	if envPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			envPath = filepath.Join(home, ".nezha", "admin.env")
		}
	}
	fileEnv := loadEnvFile(envPath)
	getDefault := func(key, fallback string) string {
		if v := os.Getenv(key); v != "" {
			return v
		}
		if v := fileEnv[key]; v != "" {
			return v
		}
		return fallback
	}

	socketPath := getDefault("NEZHA_SOCKET", "nezha.sock")
	adminID := getDefault("NEZHA_CAP_ID", getDefault("NEZHA_ADMIN_ID", ""))
	adminKeyHex := getDefault("NEZHA_CAP_KEY", getDefault("NEZHA_ADMIN_KEY", ""))
	devPrincipal := getDefault("NEZHA_DEV_ID", "")
	verbose := false

	global := flag.NewFlagSet("nezha-admin", flag.ContinueOnError)
	global.SetOutput(os.Stderr)
	global.Usage = usage
	global.StringVar(&socketPath, "socket", socketPath, "")
	global.StringVar(&adminID, "admin-id", adminID, "")
	global.StringVar(&adminID, "cap-id", adminID, "")
	global.StringVar(&adminKeyHex, "admin-key", adminKeyHex, "")
	global.StringVar(&adminKeyHex, "cap-key", adminKeyHex, "")
	global.StringVar(&devPrincipal, "dev", devPrincipal, "")
	global.BoolVar(&verbose, "verbose", false, "")
	if err := global.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	args := global.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	cmd := args[0]
	rest := args[1:]
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		usage()
		os.Exit(0)
	}
	if cmd != "hello" && (adminID == "" || adminKeyHex == "") {
		fmt.Fprintln(os.Stderr, "admin-id and admin-key are required (run ./nezha init or set NEZHA_ADMIN_ID / NEZHA_ADMIN_KEY)")
		os.Exit(2)
	}
	key, err := hex.DecodeString(adminKeyHex)
	if err != nil && adminKeyHex != "" {
		fmt.Fprintln(os.Stderr, "bad admin-key hex:", err)
		os.Exit(2)
	}
	if adminKeyHex != "" && len(key) != 32 {
		fmt.Fprintln(os.Stderr, "admin-key must decode to 32 bytes")
		os.Exit(2)
	}

	var op byte
	var body []byte
	var flags uint16
	rawOutput := false
	isAllCmd := false
	activeOnly := false
	colorMode := "auto"
	sub := flag.NewFlagSet(cmd, flag.ExitOnError)
	var name, value, prefix, dev, capID string
	var version, expected, count, from, expiresU uint64
	switch cmd {
	case "hello":
		sub.Parse(rest)
		op = opHello
	case "all":
		var showVersionsAlias, forceColor, noColor bool
		sub.StringVar(&prefix, "prefix", "", "")
		sub.BoolVar(&activeOnly, "active", false, "")
		sub.BoolVar(&showVersionsAlias, "versions", false, "")
		sub.BoolVar(&forceColor, "color", false, "")
		sub.BoolVar(&noColor, "no-color", false, "")
		sub.Parse(reorderFlags(rest, map[string]bool{
			"active":   true,
			"versions": true,
			"color":    true,
			"no-color": true,
		}))
		seen := visitedFlags(sub)
		if !seen["prefix"] && len(sub.Args()) >= 1 {
			prefix = sub.Args()[0]
		}
		if showVersionsAlias {
			activeOnly = false
		}
		if forceColor {
			colorMode = "always"
		}
		if noColor {
			colorMode = "never"
		}
		isAllCmd = true
	case "put":
		sub.StringVar(&name, "name", "", "")
		sub.StringVar(&value, "value", "", "")
		sub.Uint64Var(&expected, "cas", 0, "")
		sub.Parse(reorderFlags(rest, nil))
		seen := visitedFlags(sub)
		pos := sub.Args()
		if name == "" && len(pos) >= 1 {
			name = pos[0]
		}
		if !seen["value"] && len(pos) >= 2 {
			value = pos[1]
			seen["value"] = true
		}
		if name == "" || !seen["value"] {
			fmt.Fprintln(os.Stderr, "put requires <name> <value> or --name and --value")
			os.Exit(2)
		}
		op = opSecretPut
		body = append(body, tlv(tagName, []byte(name))...)
		body = append(body, tlv(tagValue, []byte(value))...)
		if seen["cas"] {
			flags |= flagCAS
			body = append(body, tlvU32(tagVersion, requireUint32("cas", expected))...)
		}
	case "get":
		sub.StringVar(&name, "name", "", "")
		sub.Uint64Var(&version, "version", 0, "")
		sub.BoolVar(&rawOutput, "raw", false, "")
		sub.Parse(reorderFlags(rest, map[string]bool{"raw": true}))
		seen := visitedFlags(sub)
		pos := sub.Args()
		if name == "" && len(pos) >= 1 {
			name = pos[0]
		}
		if !seen["version"] && len(pos) >= 2 {
			v, err := strconv.ParseUint(pos[1], 10, 32)
			if err != nil {
				fmt.Fprintln(os.Stderr, "bad version:", err)
				os.Exit(2)
			}
			version = v
			seen["version"] = true
		}
		if name == "" {
			fmt.Fprintln(os.Stderr, "get requires <name>[.<version>] or --name")
			os.Exit(2)
		}
		var err error
		name, version, seen["version"], err = splitNameVersion(name, version, seen["version"])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		op = opSecretGet
		body = append(body, tlv(tagName, []byte(name))...)
		if seen["version"] {
			flags |= flagExplicit
			body = append(body, tlvU32(tagVersion, requireUint32("version", version))...)
		}
	case "inspect":
		sub.StringVar(&name, "name", "", "")
		sub.Parse(rest)
		if name == "" && len(sub.Args()) >= 1 {
			name = sub.Args()[0]
		}
		if name == "" {
			fmt.Fprintln(os.Stderr, "inspect requires <name> or --name")
			os.Exit(2)
		}
		op = opSecretInspect
		body = append(body, tlv(tagName, []byte(name))...)
	case "list":
		sub.StringVar(&prefix, "prefix", "", "")
		sub.Parse(rest)
		seen := visitedFlags(sub)
		if !seen["prefix"] && len(sub.Args()) >= 1 {
			prefix = sub.Args()[0]
			seen["prefix"] = true
		}
		op = opSecretList
		if seen["prefix"] {
			body = append(body, tlv(tagNamePrefix, []byte(prefix))...)
		}
	case "deprecate", "activate", "revoke":
		sub.StringVar(&name, "name", "", "")
		sub.Uint64Var(&version, "version", 0, "")
		sub.Parse(reorderFlags(rest, nil))
		seen := visitedFlags(sub)
		pos := sub.Args()
		if name == "" && len(pos) >= 1 {
			name = pos[0]
		}
		if !seen["version"] && len(pos) >= 2 {
			v, err := strconv.ParseUint(pos[1], 10, 32)
			if err != nil {
				fmt.Fprintln(os.Stderr, "bad version:", err)
				os.Exit(2)
			}
			version = v
			seen["version"] = true
		}
		if name != "" {
			var err error
			name, version, seen["version"], err = splitNameVersion(name, version, seen["version"])
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
		}
		if name == "" || !seen["version"] {
			fmt.Fprintf(os.Stderr, "%s requires <name>.<version> or <name> <version>\n", cmd)
			os.Exit(2)
		}
		body = append(body, tlv(tagName, []byte(name))...)
		body = append(body, tlvU32(tagVersion, requireUint32("version", version))...)
		switch cmd {
		case "deprecate":
			op = opSecretDeprec
		case "activate":
			op = opSecretActivate
		case "revoke":
			op = opSecretRevoke
		}
	case "destroy":
		sub.StringVar(&name, "name", "", "")
		sub.Uint64Var(&version, "version", 0, "")
		sub.Parse(reorderFlags(rest, nil))
		seen := visitedFlags(sub)
		pos := sub.Args()
		if name == "" && len(pos) >= 1 {
			name = pos[0]
		}
		if !seen["version"] && len(pos) >= 2 {
			v, err := strconv.ParseUint(pos[1], 10, 32)
			if err != nil {
				fmt.Fprintln(os.Stderr, "bad version:", err)
				os.Exit(2)
			}
			version = v
			seen["version"] = true
		}
		if name == "" {
			fmt.Fprintln(os.Stderr, "destroy requires <name>[.<version>] or --name")
			os.Exit(2)
		}
		var err error
		name, version, seen["version"], err = splitNameVersion(name, version, seen["version"])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		op = opSecretDestroy
		body = append(body, tlv(tagName, []byte(name))...)
		if seen["version"] {
			body = append(body, tlvU32(tagVersion, requireUint32("version", version))...)
		} else {
			flags |= flagDestroyAll
		}
	case "cap-issue":
		var scopes string
		sub.StringVar(&dev, "dev", "", "")
		sub.StringVar(&scopes, "scopes", "", "")
		sub.Uint64Var(&expiresU, "expires", 0, "")
		sub.StringVar(&prefix, "prefix", "", "")
		sub.Parse(reorderFlags(rest, nil))
		seen := visitedFlags(sub)
		pos := sub.Args()
		if dev == "" && len(pos) >= 1 {
			dev = pos[0]
		}
		if scopes == "" && len(pos) >= 2 {
			scopes = pos[1]
		}
		if !seen["prefix"] && len(pos) >= 3 {
			prefix = pos[2]
			seen["prefix"] = true
		}
		if dev == "" || scopes == "" {
			fmt.Fprintln(os.Stderr, "cap-issue requires <dev> <scopes> [prefix] or --dev and --scopes")
			os.Exit(2)
		}
		sc, err := parseScopes(scopes)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad scopes:", err)
			os.Exit(2)
		}
		op = opCapIssue
		body = append(body, tlv(tagDevID, []byte(dev))...)
		body = append(body, tlvU32(tagScopes, sc)...)
		if seen["expires"] {
			body = append(body, tlvU64(tagExpires, expiresU)...)
		}
		if seen["prefix"] {
			body = append(body, tlv(tagNamePrefix, []byte(prefix))...)
		}
	case "cap-list":
		sub.StringVar(&dev, "dev", "", "")
		sub.Parse(rest)
		seen := visitedFlags(sub)
		if !seen["dev"] && len(sub.Args()) >= 1 {
			dev = sub.Args()[0]
			seen["dev"] = true
		}
		op = opCapList
		if seen["dev"] {
			body = append(body, tlv(tagDevID, []byte(dev))...)
		}
	case "cap-revoke", "cap-rotate", "cap-inspect":
		sub.StringVar(&capID, "cap-id", "", "")
		sub.Parse(rest)
		if capID == "" && len(sub.Args()) >= 1 {
			capID = sub.Args()[0]
		}
		if capID == "" {
			fmt.Fprintf(os.Stderr, "%s requires <cap_id> or --cap-id\n", cmd)
			os.Exit(2)
		}
		body = append(body, tlv(tagCapID, []byte(capID))...)
		switch cmd {
		case "cap-revoke":
			op = opCapRevoke
		case "cap-rotate":
			op = opCapRotate
		case "cap-inspect":
			op = opCapInspect
		}
	case "audit-head":
		sub.Parse(rest)
		op = opAuditHead
	case "audit-verify":
		sub.Parse(rest)
		op = opAuditVerify
	case "audit-tail":
		sub.Uint64Var(&from, "from", 1, "")
		sub.Uint64Var(&count, "count", 16, "")
		sub.Parse(rest)
		op = opAuditTail
		body = append(body, tlvU64(tagAuditSeq, from)...)
		body = append(body, tlvU32(tagCount, requireUint32("count", count))...)
	case "shutdown":
		sub.Parse(rest)
		op = opShutdown
	default:
		usage()
		os.Exit(2)
	}

	conn, err := net.DialTimeout("unix", socketPath, 10*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		os.Exit(1)
	}
	defer conn.Close()

	authType := byte(1)
	principal := "admin"
	if devPrincipal != "" {
		authType = 2
		principal = devPrincipal
	}
	c := &client{
		conn:      conn,
		authType:  authType,
		principal: principal,
		capID:     adminID,
		capKey:    key,
		hasAuth:   adminID != "" && len(key) == 32,
		verbose:   verbose,
	}

	if isAllCmd {
		os.Exit(runAllTable(c, prefix, activeOnly, colorMode))
	}

	status, tlvs, aseq, err := c.call(op, body, flags)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rpc:", err)
		os.Exit(1)
	}
	if status != 0 {
		printErrorStatus(status, aseq, tlvs)
		os.Exit(1)
	}
	if op == opSecretGet {
		var versionVal, stateVal []byte
		for _, tv := range tlvs {
			switch tv.tag {
			case tagValue:
				os.Stdout.Write(tv.val)
				if !rawOutput {
					os.Stdout.Write([]byte("\n"))
				}
			case tagVersion:
				versionVal = tv.val
			case tagState:
				stateVal = tv.val
			}
		}
		if c.verbose {
			fmt.Fprintf(os.Stderr, "version=v%d state=%s audit_seq=%d\n", beU32(versionVal), formatSecretState(beU8(stateVal)), aseq)
		}
		return
	}
	fmt.Printf("ok audit_seq=%d\n", aseq)
	dumpReadableTLVs(os.Stdout, tlvs, "")
}

// 从字节切片读取大端序 32 位整数。
// 切片长度不足 4 字节时返回 0，用于打印 GET 响应版本号的调试信息。
func beU32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

// 从字节切片读取首字节。
// 切片为空时返回 0，用于打印版本状态等单字节字段。
func beU8(b []byte) uint8 {
	if len(b) < 1 {
		return 0
	}
	return b[0]
}

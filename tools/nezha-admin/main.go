// NezhaVault 可选 Go 原始二进制帧调用工具。
// 该工具不属于核心程序，只通过 Unix 套接字发送 NZV1 帧，并内置 SM3 与 HMAC-SM3 实现以完成管理员能力鉴权。
package main

import (
	"bytes"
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
	"strconv"
	"time"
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
	b := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(b[0:2], tag)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(val)))
	copy(b[4:], val)
	return b
}

func tlvBytes(tag uint16, val []byte) []byte { return tlv(tag, val) }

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

// 保存单条套接字连接与管理员认证信息的客户端状态。
// client 记录自增请求编号，并在每个请求中生成随机数与时间戳用于构造认证块。
type client struct {
	conn     net.Conn
	rid      uint64
	adminID  string
	adminKey []byte
	hasAdmin bool
	verbose  bool
}

// 发送一个 NZV1 请求帧并读取完整响应。
// 函数为认证请求构造前缀、主体、能力编号与能力密钥的 HMAC-SM3 签名，解析响应头与 TLV 响应体，并校验响应魔数与请求编号回显。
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
	if c.hasAdmin && op != opHello {
		principal := []byte("admin")
		keyid := []byte(c.adminID)
		authLen = 40 + len(principal) + len(keyid)
	}
	binary.BigEndian.PutUint32(header[12:16], uint32(authLen))
	binary.BigEndian.PutUint64(header[16:24], c.rid)
	binary.BigEndian.PutUint64(header[24:32], ts)
	copy(header[32:48], nonce[:])
	if authLen > 0 {
		principal := []byte("admin")
		keyid := []byte(c.adminID)
		block := make([]byte, 40+len(principal)+len(keyid))
		block[0] = 1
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
		mac := hmacSM3(c.adminKey, transcript)
		copy(block[8:40], mac[:])
		authBlock = block
	}
	frame := append(header[:], authBlock...)
	frame = append(frame, body...)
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
	status := rh[5]
	blen := binary.BigEndian.Uint32(rh[8:12])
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

// 以可读形式打印响应 TLV 列表。
// 字符串与标识类字段直接显示文本，能力密钥以十六进制输出，嵌套 RECORD 递归展开。
func dumpTLVs(tlvs []tlvPair, indent string) {
	for _, tv := range tlvs {
		switch tv.tag {
		case tagName, tagDevID, tagCapID, tagWho, tagVaultID, tagSuite, tagNamePrefix:
			fmt.Printf("%s0x%04x %s\n", indent, tv.tag, string(tv.val))
		case tagValue:
			fmt.Printf("%s0x%04x (%d bytes) %s\n", indent, tv.tag, len(tv.val), string(tv.val))
		case tagCapSecret:
			fmt.Printf("%s0x%04x %s\n", indent, tv.tag, hex.EncodeToString(tv.val))
		case tagRecord:
			fmt.Printf("%s0x%04x record:\n", indent, tv.tag)
			sub, err := parseTLVs(tv.val)
			if err == nil {
				dumpTLVs(sub, indent+"  ")
			}
		default:
			if len(tv.val) <= 8 {
				fmt.Printf("%s0x%04x %s\n", indent, tv.tag, hex.EncodeToString(tv.val))
			} else {
				fmt.Printf("%s0x%04x (%d bytes) %s\n", indent, tv.tag, len(tv.val), hex.EncodeToString(tv.val))
			}
		}
	}
}

// 输出命令行用法与支持的操作命令列表。
// 列出全局参数、管理员凭据参数以及各子命令的选项说明。
func usage() {
	fmt.Fprintf(os.Stderr, `nezha-admin: raw-frame Go caller for NezhaVault
usage: nezha-admin [--socket PATH] [--admin-id ID] [--admin-key HEX] <command> [args]
commands:
  hello
  put --name N --value V [--cas N]
  get --name N [--version V]
  inspect --name N
  list [--prefix P]
  deprecate --name N --version V
  activate --name N --version V
  revoke --name N --version V
  destroy --name N [--version V]
  cap-issue --dev D --scopes HEX [--expires UNIX] [--prefix P]
  cap-list [--dev D]
  cap-revoke --cap-id ID
  cap-rotate --cap-id ID
  cap-inspect --cap-id ID
  audit-head
  audit-verify
  audit-tail [--from SEQ] [--count N]
  shutdown
`)
}

// 解析全局命令行参数与子命令参数，建立 Unix 套接字连接并调用对应协议操作。
// 支持 hello、秘密读写与状态操作、能力管理、审计查询及优雅关闭等命令。
func main() {
	socketPath := "nezha.sock"
	adminID := os.Getenv("NEZHA_ADMIN_ID")
	adminKeyHex := os.Getenv("NEZHA_ADMIN_KEY")
	cmdIdx := 1
	for cmdIdx < len(os.Args) {
		a := os.Args[cmdIdx]
		switch {
		case a == "--socket" && cmdIdx+1 < len(os.Args):
			socketPath = os.Args[cmdIdx+1]
			cmdIdx += 2
			continue
		case len(a) > 9 && a[:9] == "--socket=":
			socketPath = a[9:]
			cmdIdx++
			continue
		case a == "--admin-id" && cmdIdx+1 < len(os.Args):
			adminID = os.Args[cmdIdx+1]
			cmdIdx += 2
			continue
		case len(a) > 11 && a[:11] == "--admin-id=":
			adminID = a[11:]
			cmdIdx++
			continue
		case a == "--admin-key" && cmdIdx+1 < len(os.Args):
			adminKeyHex = os.Args[cmdIdx+1]
			cmdIdx += 2
			continue
		case len(a) > 12 && a[:12] == "--admin-key=":
			adminKeyHex = a[12:]
			cmdIdx++
			continue
		}
		break
	}
	if cmdIdx >= len(os.Args) {
		usage()
		os.Exit(2)
	}
	args := os.Args[cmdIdx:]
	cmd := args[0]
	rest := args[1:]
	if cmd != "hello" && (adminID == "" || adminKeyHex == "") {
		fmt.Fprintln(os.Stderr, "admin-id and admin-key are required for this command")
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
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		os.Exit(1)
	}
	defer conn.Close()
	c := &client{conn: conn, adminID: adminID, adminKey: key, hasAdmin: adminID != "" && len(key) == 32}
	var op byte
	var body []byte
	var flags uint16
	sub := flag.NewFlagSet(cmd, flag.ExitOnError)
	var name, value, prefix, dev, capID, capIDOut string
	var version, expected, count, from uint
	switch cmd {
	case "hello":
		op = opHello
	case "put":
		sub.StringVar(&name, "name", "", "")
		sub.StringVar(&value, "value", "", "")
		sub.UintVar(&expected, "cas", 0, "")
		sub.Parse(rest)
		op = opSecretPut
		body = append(body, tlv(tagName, []byte(name))...)
		body = append(body, tlv(tagValue, []byte(value))...)
		if hasFlag(rest, "cas") {
			flags |= flagCAS
			body = append(body, tlvU32(tagVersion, uint32(expected))...)
		}
	case "get":
		sub.StringVar(&name, "name", "", "")
		sub.UintVar(&version, "version", 0, "")
		sub.Parse(rest)
		op = opSecretGet
		body = append(body, tlv(tagName, []byte(name))...)
		if hasFlag(rest, "version") {
			flags |= flagExplicit
			body = append(body, tlvU32(tagVersion, uint32(version))...)
		}
	case "inspect":
		sub.StringVar(&name, "name", "", "")
		sub.Parse(rest)
		op = opSecretInspect
		body = append(body, tlv(tagName, []byte(name))...)
	case "list":
		sub.StringVar(&prefix, "prefix", "", "")
		sub.Parse(rest)
		op = opSecretList
		if hasFlag(rest, "prefix") {
			body = append(body, tlv(tagNamePrefix, []byte(prefix))...)
		}
	case "deprecate", "activate", "revoke":
		sub.StringVar(&name, "name", "", "")
		sub.UintVar(&version, "version", 0, "")
		sub.Parse(rest)
		body = append(body, tlv(tagName, []byte(name))...)
		body = append(body, tlvU32(tagVersion, uint32(version))...)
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
		sub.UintVar(&version, "version", 0, "")
		sub.Parse(rest)
		op = opSecretDestroy
		body = append(body, tlv(tagName, []byte(name))...)
		if hasFlag(rest, "version") {
			body = append(body, tlvU32(tagVersion, uint32(version))...)
		} else {
			flags |= flagDestroyAll
		}
	case "cap-issue":
		var scopes string
		sub.StringVar(&dev, "dev", "", "")
		sub.StringVar(&scopes, "scopes", "", "")
		sub.Uint64Var(&expiresU, "expires", 0, "")
		sub.StringVar(&prefix, "prefix", "", "")
		sub.Parse(rest)
		sc, err := strconv.ParseUint(scopes, 16, 32)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad scopes:", err)
			os.Exit(2)
		}
		op = opCapIssue
		body = append(body, tlv(tagDevID, []byte(dev))...)
		body = append(body, tlvU32(tagScopes, uint32(sc))...)
		if hasFlag(rest, "expires") {
			body = append(body, tlvU64(tagExpires, expiresU)...)
		}
		if hasFlag(rest, "prefix") {
			body = append(body, tlv(tagNamePrefix, []byte(prefix))...)
		}
	case "cap-list":
		sub.StringVar(&dev, "dev", "", "")
		sub.Parse(rest)
		op = opCapList
		if hasFlag(rest, "dev") {
			body = append(body, tlv(tagDevID, []byte(dev))...)
		}
	case "cap-revoke", "cap-rotate", "cap-inspect":
		sub.StringVar(&capID, "cap-id", "", "")
		sub.Parse(rest)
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
		op = opAuditHead
	case "audit-verify":
		op = opAuditVerify
	case "audit-tail":
		sub.UintVar(&from, "from", 1, "")
		sub.UintVar(&count, "count", 16, "")
		sub.Parse(rest)
		op = opAuditTail
		body = append(body, tlvU64(tagAuditSeq, uint64(from))...)
		body = append(body, tlvU32(tagCount, uint32(count))...)
	case "shutdown":
		op = opShutdown
	default:
		_ = capIDOut
		usage()
		os.Exit(2)
	}
	status, tlvs, aseq, err := c.call(op, body, flags)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rpc:", err)
		os.Exit(1)
	}
	if status != 0 {
		fmt.Fprintf(os.Stderr, "error status=%d audit_seq=%d\n", status, aseq)
		dumpTLVs(tlvs, "")
		os.Exit(1)
	}
	if op == opSecretGet {
		var versionVal, stateVal []byte
		for _, tv := range tlvs {
			switch tv.tag {
			case tagValue:
				os.Stdout.Write(tv.val)
				os.Stdout.Write([]byte("\n"))
			case tagVersion:
				versionVal = tv.val
			case tagState:
				stateVal = tv.val
			}
		}
		if c.verbose {
			fmt.Fprintf(os.Stderr, "version=%d state=%d audit_seq=%d\n", beU32(versionVal), beU8(stateVal), aseq)
		}
		return
	}
	fmt.Printf("status=0 audit_seq=%d\n", aseq)
	dumpTLVs(tlvs, "")
}

// 全局变量保存 cap-issue 子命令解析出的有效期参数。
// 该变量在子命令参数解析阶段由 flag 包写入，随后用于构造能力有效期 TLV。
var expiresU uint64

// 检查子命令参数列表中是否显式出现某个布尔标志名。
// 同时支持 -name 与 --name 以及带等号的 --name=value 形式。
func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == "-"+name || a == "--"+name || len(a) > len(name)+2 && (a[:len(name)+2] == "--"+name+"=" || a[:len(name)+1] == "-"+name+"=") {
			return true
		}
	}
	return false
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

var _ = bytes.Equal

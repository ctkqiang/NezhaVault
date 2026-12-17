// NezhaVault 零依赖 Go 原始二进制帧客户端示例。
// 仅使用 Go 标准库，内置 SM3 与 HMAC-SM3，直接连接 Unix 域套接字读取任意版本密钥。
//
// 用法：
//
//	go run ./demo/go testing
//	go run ./demo/go testing.1
//	NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> go run ./demo/go prod_api.1 --raw
package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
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
	reqMagic     = 0x4E5A5631
	respMagic    = 0x4E5A5231
	opSecretGet  = 0x11
	tagName      = 0x0001
	tagValue     = 0x0002
	tagVersion   = 0x0003
	flagExplicit = 0x0001
)

func rotl(x uint32, n uint) uint32 { return bits.RotateLeft32(x, int(n&31)) }
func p0(x uint32) uint32           { return x ^ rotl(x, 9) ^ rotl(x, 17) }
func p1(x uint32) uint32           { return x ^ rotl(x, 15) ^ rotl(x, 23) }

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
		a, b, c, d, e, f, g, hh := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
		for j := 0; j < 64; j++ {
			var tj uint32 = 0x7a879d8a
			if j < 16 {
				tj = 0x79cc4519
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

func hmacSM3(key, data []byte) [32]byte {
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
	inner := make([]byte, 0, 64+len(data))
	inner = append(inner, ipad[:]...)
	inner = append(inner, data...)
	ih := sm3Sum(inner)
	outer := make([]byte, 0, 96)
	outer = append(outer, opad[:]...)
	outer = append(outer, ih[:]...)
	return sm3Sum(outer)
}

func loadEnvFile(path string) map[string]string {
	out := make(map[string]string)
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out
}

type config struct {
	socketPath string
	authType   byte
	principal  string
	capID      string
	capKey     []byte
}

func loadConfig() (config, error) {
	home, _ := os.UserHomeDir()
	envPath := os.Getenv("NEZHA_ENV")
	if envPath == "" && home != "" {
		envPath = filepath.Join(home, ".nezha", "admin.env")
	}
	fileCfg := loadEnvFile(envPath)
	pick := func(k, fb string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		if v := fileCfg[k]; v != "" {
			return v
		}
		return fb
	}
	sock := pick("NEZHA_SOCKET", filepath.Join(home, ".nezha", "nezha.sock"))
	devID := pick("NEZHA_DEV_ID", "")
	capID := pick("NEZHA_CAP_ID", pick("NEZHA_ADMIN_ID", ""))
	capKeyHex := pick("NEZHA_CAP_KEY", pick("NEZHA_ADMIN_KEY", ""))
	if capID == "" || capKeyHex == "" {
		return config{}, errors.New("missing NEZHA_CAP_ID/NEZHA_CAP_KEY (or ~/.nezha/admin.env)")
	}
	key, err := hex.DecodeString(capKeyHex)
	if err != nil || len(key) != 32 {
		return config{}, errors.New("cap key must be 64 hex chars (32 bytes)")
	}
	authType := byte(1)
	principal := "admin"
	if devID != "" {
		authType = 2
		principal = devID
	}
	return config{
		socketPath: sock,
		authType:   authType,
		principal:  principal,
		capID:      capID,
		capKey:     key,
	}, nil
}

func tlv(tag uint16, val []byte) []byte {
	out := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(out[0:2], tag)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(val)))
	copy(out[4:], val)
	return out
}

func getSecret(keySpec string, cfg config) ([]byte, uint32, error) {
	name := keySpec
	var ver uint32
	var hasVer bool
	if dot := strings.LastIndexByte(keySpec, '.'); dot >= 0 {
		name = keySpec[:dot]
		vStr := strings.TrimPrefix(keySpec[dot+1:], "v")
		parsed, err := strconv.ParseUint(vStr, 10, 32)
		if name == "" || err != nil || parsed == 0 {
			return nil, 0, fmt.Errorf("invalid key.version: %s", keySpec)
		}
		ver = uint32(parsed)
		hasVer = true
	}

	body := tlv(tagName, []byte(name))
	var flags uint16
	if hasVer {
		flags = flagExplicit
		var vb [4]byte
		binary.BigEndian.PutUint32(vb[:], ver)
		body = append(body, tlv(tagVersion, vb[:])...)
	}

	authLen := uint32(40 + len(cfg.principal) + len(cfg.capID))
	var hdr [48]byte
	binary.BigEndian.PutUint32(hdr[0:4], reqMagic)
	hdr[4] = 1
	hdr[5] = opSecretGet
	binary.BigEndian.PutUint16(hdr[6:8], flags)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(body)))
	binary.BigEndian.PutUint32(hdr[12:16], authLen)
	binary.BigEndian.PutUint64(hdr[16:24], 1)
	binary.BigEndian.PutUint64(hdr[24:32], uint64(time.Now().Unix()))
	if _, err := rand.Read(hdr[32:48]); err != nil {
		return nil, 0, err
	}

	var prefix [8]byte
	prefix[0] = cfg.authType
	prefix[1] = 1
	binary.BigEndian.PutUint16(prefix[2:4], uint16(len(cfg.principal)))
	binary.BigEndian.PutUint16(prefix[4:6], uint16(len(cfg.capID)))

	transcript := make([]byte, 0, 56+len(cfg.principal)+len(cfg.capID)+len(body))
	transcript = append(transcript, hdr[:]...)
	transcript = append(transcript, prefix[:]...)
	transcript = append(transcript, []byte(cfg.principal)...)
	transcript = append(transcript, []byte(cfg.capID)...)
	transcript = append(transcript, body...)
	mac := hmacSM3(cfg.capKey, transcript)

	frame := make([]byte, 0, 48+int(authLen)+len(body))
	frame = append(frame, hdr[:]...)
	frame = append(frame, prefix[:]...)
	frame = append(frame, mac[:]...)
	frame = append(frame, []byte(cfg.principal)...)
	frame = append(frame, []byte(cfg.capID)...)
	frame = append(frame, body...)

	conn, err := net.DialTimeout("unix", cfg.socketPath, 5*time.Second)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(frame); err != nil {
		return nil, 0, err
	}
	var rh [32]byte
	if _, err := io.ReadFull(conn, rh[:]); err != nil {
		return nil, 0, err
	}
	if binary.BigEndian.Uint32(rh[0:4]) != respMagic {
		return nil, 0, errors.New("bad response magic")
	}
	if rh[5] != 0 {
		return nil, 0, fmt.Errorf("vault error status=%d", rh[5])
	}
	blen := binary.BigEndian.Uint32(rh[8:12])
	rbody := make([]byte, blen)
	if _, err := io.ReadFull(conn, rbody); err != nil {
		return nil, 0, err
	}
	var val []byte
	var gotVer uint32
	for off := 0; off+4 <= len(rbody); {
		t := binary.BigEndian.Uint16(rbody[off : off+2])
		l := int(binary.BigEndian.Uint16(rbody[off+2 : off+4]))
		slice := rbody[off+4 : off+4+l]
		if t == tagValue {
			val = slice
		} else if t == tagVersion && l == 4 {
			gotVer = binary.BigEndian.Uint32(slice)
		}
		off += 4 + l
	}
	if val == nil {
		return nil, 0, errors.New("missing TAG_VALUE in response")
	}
	return val, gotVer, nil
}

func main() {
	raw := false
	keySpec := "testing"
	for _, a := range os.Args[1:] {
		if a == "--raw" {
			raw = true
		} else if !strings.HasPrefix(a, "-") {
			keySpec = a
		}
	}
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[go] error: %v\n", err)
		os.Exit(1)
	}
	val, ver, err := getSecret(keySpec, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[go] error: %v\n", err)
		os.Exit(1)
	}
	if raw {
		_, _ = os.Stdout.Write(val)
	} else {
		fmt.Printf("[go] %s (v%d) = %s\n", keySpec, ver, string(val))
	}
}

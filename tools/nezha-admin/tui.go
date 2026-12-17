// NezhaVault 终端表格视图与人类可读格式化辅助。
// 提供 `all` 脱敏彩色表格视图，以及协议标签、状态码、权限掩码与时间戳的可读展示。
package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

type palette struct {
	rst string
	bld string
	dim string
	red string
	grn string
	yel string
	blu string
	mag string
	cyn string
	wht string
}

func useColor(mode string) bool {
	switch mode {
	case "always":
		return true
	case "never":
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func makePalette(color bool) palette {
	if !color {
		return palette{}
	}
	return palette{
		rst: "\033[0m",
		bld: "\033[1m",
		dim: "\033[2m",
		red: "\033[31m",
		grn: "\033[32m",
		yel: "\033[33m",
		blu: "\033[34m",
		mag: "\033[35m",
		cyn: "\033[36m",
		wht: "\033[37m",
	}
}

func statusName(code byte) string {
	switch code {
	case 0:
		return "E_OK"
	case 1:
		return "E_PROTO"
	case 2:
		return "E_AUTH"
	case 3:
		return "E_SCOPE"
	case 4:
		return "E_NOT_FOUND"
	case 5:
		return "E_VERSION_CONFLICT"
	case 6:
		return "E_EXPLICIT_REQUIRED"
	case 7:
		return "E_DEPRECATED_FORBIDDEN"
	case 8:
		return "E_REVOKED"
	case 9:
		return "E_DESTROYED"
	case 10:
		return "E_INVALID_ARG"
	case 11:
		return "E_AUDIT_FAIL"
	case 12:
		return "E_INTERNAL"
	case 13:
		return "E_REPLAY"
	case 14:
		return "E_EXPIRED"
	case 15:
		return "E_FRAME_TOO_LARGE"
	case 16:
		return "E_UNSUPPORTED"
	case 17:
		return "E_STORE_FAIL"
	case 18:
		return "E_CAP_REVOKED"
	case 19:
		return "E_LIMIT"
	case 20:
		return "E_STATE"
	default:
		return fmt.Sprintf("E_UNKNOWN_%d", code)
	}
}

func statusHint(code byte) string {
	switch code {
	case 3:
		return "当前凭据缺少该操作权限位或密钥名称前缀不匹配"
	case 4:
		return "目标密钥、版本或能力不存在"
	case 6:
		return "当前没有活跃版本，请使用 <key>.<version> 显式指定版本（如 get testing.1）"
	case 7:
		return "读取已弃用版本需要 deprecated_ok 权限位并使用 <key>.<version>（如 get testing.1）"
	case 10:
		return "参数非法（提示：密钥名与前缀仅允许小写字母、数字、_、-，最多 64 字节，不可含点号或大写）"
	case 18:
		return "该能力已被吊销或轮换，请改用新签发的能力凭据"
	default:
		return ""
	}
}

func formatSecretState(s byte) string {
	switch s {
	case 1:
		return "active"
	case 2:
		return "deprecated"
	case 3:
		return "revoked"
	case 4:
		return "destroyed"
	default:
		return fmt.Sprintf("state(%d)", s)
	}
}

func formatCapState(s byte) string {
	switch s {
	case 1:
		return "active"
	case 2:
		return "revoked"
	default:
		return fmt.Sprintf("state(%d)", s)
	}
}

func formatCapKind(k byte) string {
	switch k {
	case 1:
		return "dev"
	case 2:
		return "admin"
	default:
		return fmt.Sprintf("kind(%d)", k)
	}
}

func formatOpcode(op byte) string {
	switch op {
	case opHello:
		return "HELLO"
	case opSecretPut:
		return "SECRET_PUT"
	case opSecretGet:
		return "SECRET_GET"
	case opSecretInspect:
		return "SECRET_INSPECT"
	case opSecretList:
		return "SECRET_LIST"
	case opSecretDeprec:
		return "SECRET_DEPRECATE"
	case opSecretActivate:
		return "SECRET_ACTIVATE"
	case opSecretRevoke:
		return "SECRET_REVOKE"
	case opSecretDestroy:
		return "SECRET_DESTROY"
	case opCapIssue:
		return "CAP_ISSUE"
	case opCapList:
		return "CAP_LIST"
	case opCapRevoke:
		return "CAP_REVOKE"
	case opCapRotate:
		return "CAP_ROTATE"
	case opCapInspect:
		return "CAP_INSPECT"
	case opAuditVerify:
		return "AUDIT_VERIFY"
	case opAuditTail:
		return "AUDIT_TAIL"
	case opAuditHead:
		return "AUDIT_HEAD"
	case opShutdown:
		return "SHUTDOWN"
	default:
		return fmt.Sprintf("0x%02x", op)
	}
}

func formatScopes(mask uint32) string {
	if mask == 0x07FF {
		return "all"
	}
	defs := []struct {
		bit  uint32
		name string
	}{
		{0x0001, "read"},
		{0x0002, "inspect"},
		{0x0004, "list"},
		{0x0008, "write"},
		{0x0010, "deprecate"},
		{0x0020, "activate"},
		{0x0040, "revoke"},
		{0x0080, "destroy"},
		{0x0100, "deprecated_ok"},
		{0x0200, "cap_manage"},
		{0x0400, "audit_read"},
	}
	var parts []string
	for _, d := range defs {
		if mask&d.bit != 0 {
			parts = append(parts, d.name)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ",")
}

func formatUnixTime(sec uint64) string {
	if sec == 0 {
		return "-"
	}
	return time.Unix(int64(sec), 0).Format("2006-01-02 15:04:05")
}

func formatRedactedLast4(state byte, last4 []byte) string {
	if state == 3 || state == 4 {
		return "<erased>"
	}
	if len(last4) != 4 {
		return "••••••••"
	}
	allZero := true
	printable := true
	for _, b := range last4 {
		if b != 0 {
			allZero = false
		}
		if b < 0x20 || b > 0x7e {
			printable = false
		}
	}
	if allZero {
		return "<erased>"
	}
	if printable {
		return "••••••••" + string(last4)
	}
	return "••••••" + hex.EncodeToString(last4)
}

func beU64(b []byte) uint64 {
	if len(b) < 8 {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func beU16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

// 将 TLV 列表以人类可读字段名与格式化值打印到目标输出流。
func dumpReadableTLVs(w io.Writer, tlvs []tlvPair, indent string) {
	for _, tv := range tlvs {
		switch tv.tag {
		case tagName:
			fmt.Fprintf(w, "%sname=%s\n", indent, string(tv.val))
		case tagValue:
			fmt.Fprintf(w, "%svalue=(%d bytes) %s\n", indent, len(tv.val), string(tv.val))
		case tagVersion:
			fmt.Fprintf(w, "%sversion=v%d\n", indent, beU32(tv.val))
		case tagActiveVer:
			v := beU32(tv.val)
			if v == 0 {
				fmt.Fprintf(w, "%sactive_version=none\n", indent)
			} else {
				fmt.Fprintf(w, "%sactive_version=v%d\n", indent, v)
			}
		case tagState:
			fmt.Fprintf(w, "%sstate=%s\n", indent, formatSecretState(beU8(tv.val)))
		case tagCapState:
			fmt.Fprintf(w, "%scap_state=%s\n", indent, formatCapState(beU8(tv.val)))
		case tagCapKind:
			fmt.Fprintf(w, "%scap_kind=%s\n", indent, formatCapKind(beU8(tv.val)))
		case tagLast4:
			fmt.Fprintf(w, "%slast4=%s\n", indent, formatRedactedLast4(1, tv.val))
		case tagDigest:
			fmt.Fprintf(w, "%ssm3=%s\n", indent, hex.EncodeToString(tv.val))
		case tagTimestamp:
			ts := beU64(tv.val)
			fmt.Fprintf(w, "%stimestamp=%s (%d)\n", indent, formatUnixTime(ts), ts)
		case tagCreated:
			ts := beU64(tv.val)
			fmt.Fprintf(w, "%screated=%s\n", indent, formatUnixTime(ts))
		case tagChanged:
			ts := beU64(tv.val)
			fmt.Fprintf(w, "%schanged=%s\n", indent, formatUnixTime(ts))
		case tagExpires:
			ts := beU64(tv.val)
			if ts == 0 {
				fmt.Fprintf(w, "%sexpires=never\n", indent)
			} else {
				fmt.Fprintf(w, "%sexpires=%s\n", indent, formatUnixTime(ts))
			}
		case tagDevID:
			fmt.Fprintf(w, "%sdev_id=%s\n", indent, string(tv.val))
		case tagScopes:
			sc := beU32(tv.val)
			fmt.Fprintf(w, "%sscopes=0x%08x (%s)\n", indent, sc, formatScopes(sc))
		case tagCapID:
			fmt.Fprintf(w, "%scap_id=%s\n", indent, string(tv.val))
		case tagCapSecret:
			fmt.Fprintf(w, "%scap_key=%s\n", indent, hex.EncodeToString(tv.val))
		case tagNamePrefix:
			if len(tv.val) == 0 {
				fmt.Fprintf(w, "%sprefix=*\n", indent)
			} else {
				fmt.Fprintf(w, "%sprefix=%s\n", indent, string(tv.val))
			}
		case tagCount:
			fmt.Fprintf(w, "%scount=%d\n", indent, beU32(tv.val))
		case tagAuditSeq:
			fmt.Fprintf(w, "%saudit_seq=%d\n", indent, beU64(tv.val))
		case tagAuditHash:
			fmt.Fprintf(w, "%saudit_hash=%s\n", indent, hex.EncodeToString(tv.val))
		case tagProtoVer:
			fmt.Fprintf(w, "%sproto_version=%d\n", indent, beU8(tv.val))
		case tagVaultID:
			fmt.Fprintf(w, "%svault_id=%s\n", indent, string(tv.val))
		case tagSuite:
			fmt.Fprintf(w, "%ssuite=%s\n", indent, string(tv.val))
		case tagMaxFrame:
			fmt.Fprintf(w, "%smax_frame=%d\n", indent, beU32(tv.val))
		case tagMaxValue:
			fmt.Fprintf(w, "%smax_value=%d\n", indent, beU32(tv.val))
		case tagIterations:
			fmt.Fprintf(w, "%siterations=%d\n", indent, beU32(tv.val))
		case tagOpcode:
			fmt.Fprintf(w, "%sop=%s\n", indent, formatOpcode(beU8(tv.val)))
		case tagDecision:
			if beU8(tv.val) == 0 {
				fmt.Fprintf(w, "%sdecision=ALLOW\n", indent)
			} else {
				fmt.Fprintf(w, "%sdecision=DENY\n", indent)
			}
		case tagReason:
			r := beU16(tv.val)
			if r == 0 {
				fmt.Fprintf(w, "%sreason=OK\n", indent)
			} else {
				fmt.Fprintf(w, "%sreason=%s (%d)\n", indent, statusName(byte(r)), r)
			}
		case tagWho:
			fmt.Fprintf(w, "%swho=%s\n", indent, string(tv.val))
		case tagFP:
			fmt.Fprintf(w, "%sfp=%s\n", indent, hex.EncodeToString(tv.val))
		case tagRecord:
			fmt.Fprintf(w, "%srecord:\n", indent)
			sub, err := parseTLVs(tv.val)
			if err != nil {
				fmt.Fprintf(w, "%s  <invalid nested tlv: %v>\n", indent, err)
			} else {
				dumpReadableTLVs(w, sub, indent+"  ")
			}
		default:
			if len(tv.val) <= 8 {
				fmt.Fprintf(w, "%s0x%04x=%s\n", indent, tv.tag, hex.EncodeToString(tv.val))
			} else {
				fmt.Fprintf(w, "%s0x%04x=(%d bytes) %s\n", indent, tv.tag, len(tv.val), hex.EncodeToString(tv.val))
			}
		}
	}
}

type secretVersionMeta struct {
	version uint32
	state   byte
	last4   []byte
	created uint64
	changed uint64
	digest  []byte
}

type tableRow struct {
	groupBreak bool
	prefixTree string
	keyText    string
	isActive   bool
	ver        string
	state      byte
	stateTxt   string
	redacted   string
	updated    string
	sm3Short   string
}

func (r tableRow) keyPlain() string {
	s := r.prefixTree + r.keyText
	if r.isActive {
		s += " ★"
	}
	return s
}

func padRight(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func renderBorder(left, mid, right string, widths []int) string {
	var b strings.Builder
	b.WriteString(left)
	for i, w := range widths {
		b.WriteString(strings.Repeat("─", w+2))
		if i+1 < len(widths) {
			b.WriteString(mid)
		}
	}
	b.WriteString(right)
	return b.String()
}

func stateBadge(p palette, st byte) (plain string, styled string) {
	switch st {
	case 1:
		plain = "● active"
		styled = p.grn + p.bld + plain + p.rst
	case 2:
		plain = "◐ deprecated"
		styled = p.yel + plain + p.rst
	case 3:
		plain = "✕ revoked"
		styled = p.red + plain + p.rst
	case 4:
		plain = "◌ destroyed"
		styled = p.dim + plain + p.rst
	default:
		plain = "? unknown"
		styled = p.dim + plain + p.rst
	}
	return plain, styled
}

// 执行 `all` 命令：通过只读元数据接口（SECRET_LIST + SECRET_INSPECT）拉取全部密钥，
// 默认按密钥分组同时展示新旧所有版本（最新在上、旧版树形缩进），以彩色终端表格展示脱敏值、
// 状态、版本号、更新时间与 SM3 摘要，全程不读取明文；传入 activeOnly 时每个密钥仅显示一行。
func runAllTable(c *client, prefix string, activeOnly bool, colorMode string) int {
	p := makePalette(useColor(colorMode))

	var listBody []byte
	if prefix != "" {
		listBody = append(listBody, tlv(tagNamePrefix, []byte(prefix))...)
	}
	st, tlvs, aseq, err := c.call(opSecretList, listBody, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rpc:", err)
		return 1
	}
	if st != 0 {
		printErrorStatus(st, aseq, tlvs)
		return 1
	}

	type listItem struct {
		name      string
		activeVer uint32
		vcount    uint32
		state     byte
		changed   uint64
	}
	var items []listItem
	for _, tv := range tlvs {
		if tv.tag != tagRecord {
			continue
		}
		sub, err := parseTLVs(tv.val)
		if err != nil {
			continue
		}
		var it listItem
		for _, sv := range sub {
			switch sv.tag {
			case tagName:
				it.name = string(sv.val)
			case tagActiveVer:
				it.activeVer = beU32(sv.val)
			case tagCount:
				it.vcount = beU32(sv.val)
			case tagState:
				it.state = beU8(sv.val)
			case tagChanged:
				it.changed = beU64(sv.val)
			}
		}
		if it.name != "" {
			items = append(items, it)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].name < items[j].name })

	var rows []tableRow
	totalVersions := 0
	for itemIdx, it := range items {
		ist, itlvs, iaseq, ierr := c.call(opSecretInspect, tlv(tagName, []byte(it.name)), 0)
		if ierr != nil {
			fmt.Fprintln(os.Stderr, "rpc:", ierr)
			return 1
		}
		if ist != 0 {
			printErrorStatus(ist, iaseq, itlvs)
			return 1
		}
		var versions []secretVersionMeta
		for _, tv := range itlvs {
			if tv.tag != tagRecord {
				continue
			}
			sub, err := parseTLVs(tv.val)
			if err != nil {
				continue
			}
			var vm secretVersionMeta
			for _, sv := range sub {
				switch sv.tag {
				case tagVersion:
					vm.version = beU32(sv.val)
				case tagState:
					vm.state = beU8(sv.val)
				case tagLast4:
					vm.last4 = sv.val
				case tagCreated:
					vm.created = beU64(sv.val)
				case tagChanged:
					vm.changed = beU64(sv.val)
				case tagDigest:
					vm.digest = sv.val
				}
			}
			versions = append(versions, vm)
		}

		addRow := func(groupBreak bool, treePrefix, keyText string, vm secretVersionMeta, verLabel string) {
			plainSt, _ := stateBadge(p, vm.state)
			sm3Hex := hex.EncodeToString(vm.digest)
			if len(sm3Hex) > 12 {
				sm3Hex = sm3Hex[:12] + "…"
			}
			ts := vm.changed
			if ts == 0 {
				ts = vm.created
			}
			rows = append(rows, tableRow{
				groupBreak: groupBreak,
				prefixTree: treePrefix,
				keyText:    keyText,
				isActive:   vm.state == 1,
				ver:        verLabel,
				state:      vm.state,
				stateTxt:   plainSt,
				redacted:   formatRedactedLast4(vm.state, vm.last4),
				updated:    formatUnixTime(ts),
				sm3Short:   sm3Hex,
			})
		}

		if len(versions) == 0 {
			plainSt, _ := stateBadge(p, it.state)
			rows = append(rows, tableRow{
				groupBreak: itemIdx > 0,
				keyText:    it.name,
				isActive:   it.state == 1,
				ver:        "-",
				state:      it.state,
				stateTxt:   plainSt,
				redacted:   "••••••••",
				updated:    formatUnixTime(it.changed),
				sm3Short:   "-",
			})
			continue
		}

		totalVersions += len(versions)
		if activeOnly {
			chosen := versions[len(versions)-1]
			if it.activeVer > 0 {
				for _, vm := range versions {
					if vm.version == it.activeVer {
						chosen = vm
						break
					}
				}
			}
			verLabel := fmt.Sprintf("v%d", chosen.version)
			if it.vcount > 1 {
				verLabel = fmt.Sprintf("v%d/%d", chosen.version, it.vcount)
			}
			addRow(false, "", fmt.Sprintf("%s.%d", it.name, chosen.version), chosen, verLabel)
			continue
		}

		// 默认展示全部新旧版本：按版本号从新到旧排列，首行突出显示，旧版用树形前缀缩进。
		sort.Slice(versions, func(i, j int) bool { return versions[i].version > versions[j].version })
		for idx, vm := range versions {
			tree := ""
			if idx > 0 {
				if idx == len(versions)-1 {
					tree = "└─ "
				} else {
					tree = "├─ "
				}
			}
			addRow(idx == 0 && itemIdx > 0, tree, fmt.Sprintf("%s.%d", it.name, vm.version), vm, fmt.Sprintf("v%d", vm.version))
		}
	}

	titleScope := ""
	if prefix != "" {
		titleScope = fmt.Sprintf(" · prefix=%s", prefix)
	}
	if activeOnly {
		fmt.Printf("\n%s◆ 哪吒密库 · 密钥总览%s %s(%d 个密钥 · 仅当前版本%s · 值已脱敏)%s\n",
			p.bld+p.red, p.rst, p.dim, len(items), titleScope, p.rst)
	} else {
		fmt.Printf("\n%s◆ 哪吒密库 · 密钥总览%s %s(%d 个密钥 · %d 个版本%s · 新旧全览 · 值已脱敏)%s\n",
			p.bld+p.red, p.rst, p.dim, len(items), totalVersions, titleScope, p.rst)
	}

	if len(rows) == 0 {
		fmt.Printf("%s────────────────────────────────────────────────────%s\n", p.dim, p.rst)
		fmt.Printf("  %s(当前没有密钥，运行 ./nezha put <name> <value> 写入第一条密钥)%s\n\n", p.dim, p.rst)
		return 0
	}

	headers := []string{"KEY", "VER", "STATE", "VALUE (REDACTED)", "UPDATED", "SM3"}
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, r := range rows {
		vals := []string{r.keyPlain(), r.ver, r.stateTxt, r.redacted, r.updated, r.sm3Short}
		for i, v := range vals {
			if n := utf8.RuneCountInString(v); n > widths[i] {
				widths[i] = n
			}
		}
	}

	fmt.Printf("%s%s%s\n", p.dim, renderBorder("╭", "┬", "╮", widths), p.rst)
	fmt.Printf("%s│%s ", p.dim, p.rst)
	for i, h := range headers {
		fmt.Printf("%s%s%s", p.bld+p.yel, padRight(h, widths[i]), p.rst)
		fmt.Printf(" %s│%s", p.dim, p.rst)
		if i+1 < len(headers) {
			fmt.Print(" ")
		}
	}
	fmt.Println()
	fmt.Printf("%s%s%s\n", p.dim, renderBorder("├", "┼", "┤", widths), p.rst)

	for _, r := range rows {
		if r.groupBreak {
			fmt.Printf("%s%s%s\n", p.dim, renderBorder("├", "┼", "┤", widths), p.rst)
		}
		_, styledState := stateBadge(p, r.state)
		statePad := strings.Repeat(" ", widths[2]-utf8.RuneCountInString(r.stateTxt))

		keyColor := p.cyn
		if r.isActive {
			keyColor = p.cyn + p.bld
		} else if r.state == 3 || r.state == 4 {
			keyColor = p.dim
		}
		var styledKey strings.Builder
		if r.prefixTree != "" {
			styledKey.WriteString(p.dim)
			styledKey.WriteString(r.prefixTree)
			styledKey.WriteString(p.rst)
		}
		styledKey.WriteString(keyColor)
		styledKey.WriteString(r.keyText)
		styledKey.WriteString(p.rst)
		if r.isActive {
			styledKey.WriteString(" ")
			styledKey.WriteString(p.grn + p.bld + "★" + p.rst)
		}
		keyPad := strings.Repeat(" ", widths[0]-utf8.RuneCountInString(r.keyPlain()))

		valColor := p.mag
		tsColor := p.wht
		verColor := p.wht
		if r.isActive {
			valColor = p.mag + p.bld
			verColor = p.wht + p.bld
		} else if r.state == 2 {
			valColor = p.yel
			tsColor = p.dim
			verColor = p.dim
		} else if r.redacted == "<erased>" {
			valColor = p.dim
			tsColor = p.dim
			verColor = p.dim
		}

		fmt.Printf("%s│%s %s%s %s│%s %s%s%s %s│%s %s%s %s│%s %s%s%s %s│%s %s%s%s %s│%s %s%s%s %s│%s\n",
			p.dim, p.rst,
			styledKey.String(), keyPad,
			p.dim, p.rst,
			verColor, padRight(r.ver, widths[1]), p.rst,
			p.dim, p.rst,
			styledState, statePad,
			p.dim, p.rst,
			valColor, padRight(r.redacted, widths[3]), p.rst,
			p.dim, p.rst,
			tsColor, padRight(r.updated, widths[4]), p.rst,
			p.dim, p.rst,
			p.dim, padRight(r.sm3Short, widths[5]), p.rst,
			p.dim, p.rst,
		)
	}

	fmt.Printf("%s%s%s\n", p.dim, renderBorder("╰", "┴", "╯", widths), p.rst)
	fmt.Printf("%s  读取最新: ./nezha get <key> --raw  ·  读取旧版: ./nezha get <key>.<ver> --raw  ·  仅看当前: ./nezha all --active%s\n\n", p.dim, p.rst)
	return 0
}

func printErrorStatus(status byte, aseq uint64, tlvs []tlvPair) {
	fmt.Fprintf(os.Stderr, "error: %s (status=%d, audit_seq=%d)\n", statusName(status), status, aseq)
	if hint := statusHint(status); hint != "" {
		fmt.Fprintf(os.Stderr, "hint:  %s\n", hint)
	}
	if len(tlvs) > 0 {
		dumpReadableTLVs(os.Stderr, tlvs, "  ")
	}
}

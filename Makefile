# NezhaVault（哪吒密库）Makefile

SHELL := /bin/sh
MAKEFLAGS += --no-print-directory
.DELETE_ON_ERROR:

ifeq ($(origin CC),default)
CC := clang
endif

UNAME_S   := $(shell uname -s)
UNAME_M   := $(shell uname -m)
ARCH      ?= arm64
MACOS_MIN ?= 14.0
PREFIX    ?= $(HOME)/.local
BINDIR    := $(PREFIX)/bin
VERBOSE   ?= 0

BUILD     := build
VAULT_BIN := $(BUILD)/nezha-vault
ADMIN_BIN := $(BUILD)/nezha-admin
NEZHA_SRC := scripts/nezha
NEZHA_BIN := $(BUILD)/nezha

ASFLAGS   := -arch $(ARCH) -mmacosx-version-min=$(MACOS_MIN) -Isrc -Isrc/common -c
LDFLAGS   := -arch $(ARCH) -mmacosx-version-min=$(MACOS_MIN) -nostartfiles -Wl,-e,_start

SRCS       := $(sort $(wildcard src/*/*.s))
OBJS       := $(patsubst src/%.s,$(BUILD)/obj/%.o,$(SRCS))
INCS       := src/common/sys.inc src/common/nezha.inc
GO_SRCS    := $(wildcard tools/nezha-admin/*.go) tools/nezha-admin/go.mod
HAS_GO     := $(shell command -v go >/dev/null 2>&1 && echo 1 || echo 0)
BUILD_BINS := $(VAULT_BIN) $(NEZHA_BIN) $(if $(filter 1,$(HAS_GO)),$(ADMIN_BIN))

Q := $(if $(filter 1,$(VERBOSE)),,@)

# 终端样式辅助：仅在 stdout 为交互终端且未设置 NO_COLOR 时启用 ANSI 配色
define UI_INIT
if [ -t 1 ] && [ -z "$${NO_COLOR:-}" ]; then \
	C_RST='\033[0m'; C_BLD='\033[1m'; C_DIM='\033[2m'; \
	C_RED='\033[31m'; C_GRN='\033[32m'; C_YEL='\033[33m'; \
	C_BLU='\033[34m'; C_MAG='\033[35m'; C_CYN='\033[36m'; \
else \
	C_RST=''; C_BLD=''; C_DIM=''; \
	C_RED=''; C_GRN=''; C_YEL=''; \
	C_BLU=''; C_MAG=''; C_CYN=''; \
fi
endef

# $(call badge,<color_var>,<tag>,<text>)
define badge
	@$(UI_INIT); printf '  %b%-5s%b %s\n' "$${C_BLD}$${$(1)}" "$(2)" "$${C_RST}" "$(3)"
endef

.DEFAULT_GOAL := build
.PHONY: all build rebuild vault admin go-tool cross package selftest test lint docs-check check demo install uninstall clean info help

all: build

build: $(BUILD_BINS)
	@$(UI_INIT); \
	vsz="$$(du -h $(VAULT_BIN) | awk '{print $$1}')"; \
	printf '\n%b%s%b %b%s%b\n' "$$C_BLD$$C_RED" '◆' "$$C_RST" "$$C_BLD" '哪吒密库 · 构建就绪' "$$C_RST"; \
	printf '%b────────────────────────────────────────────────────%b\n' "$$C_DIM" "$$C_RST"; \
	printf '  %b✓%b %-20s %b%6s%b  %bAArch64 汇编核心%b\n' "$$C_GRN" "$$C_RST" "$(VAULT_BIN)" "$$C_CYN" "$$vsz" "$$C_RST" "$$C_DIM" "$$C_RST"; \
	if [ -x "$(ADMIN_BIN)" ]; then \
		asz="$$(du -h $(ADMIN_BIN) | awk '{print $$1}')"; \
		printf '  %b✓%b %-20s %b%6s%b  %bGo 命令行工具%b\n' "$$C_GRN" "$$C_RST" "$(ADMIN_BIN)" "$$C_CYN" "$$asz" "$$C_RST" "$$C_DIM" "$$C_RST"; \
	fi; \
	printf '  %b✓%b %-20s %b%6s%b  %b极简命令行入口%b\n' "$$C_GRN" "$$C_RST" "$(NEZHA_BIN)" "$$C_CYN" "$$(du -h $(NEZHA_BIN) | awk '{print $$1}')" "$$C_RST" "$$C_DIM" "$$C_RST"; \
	printf '\n%b快速开始%b\n' "$$C_BLD$$C_YEL" "$$C_RST"; \
	if [ ! -f "$${NEZHA_HOME:-$$HOME/.nezha}/store.nezha" ]; then \
		printf '  %b%-32s%b %b初始化并后台启动密库%b\n' "$$C_CYN" './build/nezha init && ./build/nezha start' "$$C_RST" "$$C_DIM" "$$C_RST"; \
	else \
		printf '  %b%-32s%b %b启动或查看当前密库状态%b\n' "$$C_CYN" './build/nezha start && ./build/nezha status' "$$C_RST" "$$C_DIM" "$$C_RST"; \
	fi; \
	printf '  %b%-32s%b %b安装到 ~/.local/bin 后全局运行 nezha%b\n' "$$C_CYN" 'make install' "$$C_RST" "$$C_DIM" "$$C_RST"; \
	printf '  %b%-32s%b %b一键体验完整读写与审计演示%b\n' "$$C_CYN" 'make demo' "$$C_RST" "$$C_DIM" "$$C_RST"; \
	printf '  %b%-32s%b %b运行静态检查与全套集成测试%b\n' "$$C_CYN" 'make check' "$$C_RST" "$$C_DIM" "$$C_RST"; \
	printf '  %b%-32s%b %b查看所有构建目标%b\n\n' "$$C_CYN" 'make help' "$$C_RST" "$$C_DIM" "$$C_RST"

rebuild: clean build

vault: $(VAULT_BIN)
	@$(UI_INIT); \
	vsz="$$(du -h $(VAULT_BIN) | awk '{print $$1}')"; \
	printf '  %b✓%b %s %b(%s)%b\n' "$$C_GRN" "$$C_RST" "$(VAULT_BIN)" "$$C_DIM" "$$vsz" "$$C_RST"

admin: $(ADMIN_BIN)
	@$(UI_INIT); \
	asz="$$(du -h $(ADMIN_BIN) | awk '{print $$1}')"; \
	printf '  %b✓%b %s %b(%s)%b\n' "$$C_GRN" "$$C_RST" "$(ADMIN_BIN)" "$$C_DIM" "$$asz" "$$C_RST"

go-tool: admin

CROSS_TARGETS := darwin/arm64 darwin/amd64 linux/arm64 linux/amd64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64
VERSION       ?= v0.1.0

cross: $(GO_SRCS)
	@if [ "$(HAS_GO)" != "1" ]; then \
		$(UI_INIT); \
		printf '%b✗ 错误:%b 未在 PATH 中找到 go，请先安装 Go 再执行交叉编译\n' "$$C_BLD$$C_RED" "$$C_RST" >&2; \
		exit 1; \
	fi
	@mkdir -p $(BUILD)/dist
	@$(UI_INIT); \
	printf '\n%b◆ 哪吒密库 · 跨平台 CLI 交叉编译（8 平台）%b\n' "$$C_BLD$$C_RED" "$$C_RST"; \
	printf '%b────────────────────────────────────────────────────%b\n' "$$C_DIM" "$$C_RST"; \
	for target in $(CROSS_TARGETS); do \
		os="$${target%/*}"; arch="$${target#*/}"; \
		ext=""; if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		out="$(BUILD)/dist/nezha-admin-$${os}-$${arch}$${ext}"; \
		(cd tools/nezha-admin && CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" go build -trimpath -o "../../$$out" .) || exit 1; \
		sz="$$(du -h "$$out" | awk '{print $$1}')"; \
		printf '  %b✓%b %-38s %b%6s%b\n' "$$C_GRN" "$$C_RST" "$$out" "$$C_CYN" "$$sz" "$$C_RST"; \
	done; \
	printf '\n'

package: cross
	$(call badge,C_MAG,PKG,packaging/build_packages.py ($(VERSION)))
	$(Q)python3 packaging/build_packages.py --tag "$(VERSION)" --dist-dir "$(BUILD)/dist" --out-dir release-dist $(if $(wildcard $(VAULT_BIN)),--vault-bin "$(VAULT_BIN)")

$(BUILD)/obj/%.o: src/%.s $(INCS)
	@if [ "$(UNAME_S)" != "Darwin" ] || [ "$(UNAME_M)" != "arm64" ]; then \
		$(UI_INIT); \
		printf '%b✗ 错误:%b nezha-vault 汇编核心仅支持 macOS arm64（当前: %s/%s）\n' "$$C_BLD$$C_RED" "$$C_RST" "$(UNAME_S)" "$(UNAME_M)" >&2; \
		printf '  %b提示:%b 其他平台可运行 make admin 或 make lint\n' "$$C_YEL" "$$C_RST" >&2; \
		exit 1; \
	fi
	@mkdir -p $(dir $@)
	$(if $(filter 1,$(VERBOSE)),,$(call badge,C_CYN,AS,$<))
	$(Q)$(CC) $(ASFLAGS) $< -o $@

$(VAULT_BIN): $(OBJS)
	@mkdir -p $(BUILD)
	$(if $(filter 1,$(VERBOSE)),,$(call badge,C_MAG,LD,$@))
	$(Q)$(CC) $(LDFLAGS) -o $@ $(OBJS)

$(NEZHA_BIN): $(NEZHA_SRC)
	@mkdir -p $(BUILD)
	$(if $(filter 1,$(VERBOSE)),,$(call badge,C_GRN,CLI,$@))
	$(Q)install -m 0755 $< $@

$(ADMIN_BIN): $(GO_SRCS)
	@if [ "$(HAS_GO)" != "1" ]; then \
		$(UI_INIT); \
		printf '%b✗ 错误:%b 未在 PATH 中找到 go，请先安装 Go 再构建 nezha-admin\n' "$$C_BLD$$C_RED" "$$C_RST" >&2; \
		exit 1; \
	fi
	@mkdir -p $(BUILD)
	$(if $(filter 1,$(VERBOSE)),,$(call badge,C_BLU,GO,$@))
	$(Q)cd tools/nezha-admin && CGO_ENABLED=0 go build -trimpath -o ../../$@ .

selftest: $(VAULT_BIN)
	$(call badge,C_BLU,SELF,$(VAULT_BIN) selftest)
	$(Q)$(VAULT_BIN) selftest

test: $(BUILD_BINS)
	$(call badge,C_BLU,SELF,$(VAULT_BIN) selftest)
	$(Q)$(VAULT_BIN) selftest
	$(call badge,C_BLU,TEST,tests/test_vault.py)
	$(Q)python3 tests/test_vault.py

docs-check:
	$(call badge,C_BLU,DOCS,tests/check_docs.py)
	$(Q)python3 tests/check_docs.py

lint: docs-check
	$(call badge,C_BLU,LINT,shell / python / go)
	$(Q)sh -n $(NEZHA_SRC)
	$(Q)sh -n demo/run_all.sh
	$(Q)python3 -m py_compile tests/test_vault.py tests/check_docs.py packaging/build_packages.py
	@if [ "$(HAS_GO)" = "1" ]; then \
		cd tools/nezha-admin && \
		unfmt="$$(gofmt -l .)" && \
		if [ -n "$$unfmt" ]; then echo "未格式化的 Go 文件: $$unfmt" >&2; exit 1; fi && \
		go vet ./...; \
	fi
	@$(UI_INIT); printf '  %b✓%b 静态检查全部通过\n' "$$C_GRN" "$$C_RST"

check: lint test

demo: $(BUILD_BINS)
	@$(UI_INIT); \
	tmp="$$(mktemp -d)"; \
	trap 'NEZHA_HOME="$$tmp" $(NEZHA_BIN) stop >/dev/null 2>&1 || true; rm -rf "$$tmp"' EXIT; \
	printf '\n%b◆ 哪吒密库 · 一键演示%b %b(临时隔离目录，退出自动清理)%b\n' "$$C_BLD$$C_RED" "$$C_RST" "$$C_DIM" "$$C_RST"; \
	printf '%b────────────────────────────────────────────────────%b\n' "$$C_DIM" "$$C_RST"; \
	printf '  %b1/5%b 初始化密库并启动守护进程...\n' "$$C_CYN$$C_BLD" "$$C_RST"; \
	NEZHA_HOME="$$tmp" NEZHA_PASSPHRASE="demo-passphrase-1234" NEZHA_ITERATIONS=1000 $(NEZHA_BIN) init >/dev/null; \
	NEZHA_HOME="$$tmp" NEZHA_PASSPHRASE="demo-passphrase-1234" $(NEZHA_BIN) start | sed 's/^/      /'; \
	printf '  %b2/5%b 写入多版本、读取并总览脱敏表格 (nezha all)...\n' "$$C_CYN$$C_BLD" "$$C_RST"; \
	NEZHA_HOME="$$tmp" $(NEZHA_BIN) put api_key "sk-nezha-old-1111" >/dev/null; \
	NEZHA_HOME="$$tmp" $(NEZHA_BIN) put api_key "sk-nezha-new-9999" >/dev/null; \
	NEZHA_HOME="$$tmp" $(NEZHA_BIN) put prod_db_pass "pg-secret-4242" >/dev/null; \
	got_new="$$(NEZHA_HOME="$$tmp" $(NEZHA_BIN) get api_key --raw)"; \
	got_old="$$(NEZHA_HOME="$$tmp" $(NEZHA_BIN) get api_key.1 --raw)"; \
	printf '      api_key (最新)  = %b%s%b\n' "$$C_GRN" "$$got_new" "$$C_RST"; \
	printf '      api_key.1 (旧版) = %b%s%b\n' "$$C_YEL" "$$got_old" "$$C_RST"; \
	NEZHA_HOME="$$tmp" $(NEZHA_BIN) all | sed 's/^/      /'; \
	printf '  %b3/5%b 签发受限开发者能力 (worker1 · read,inspect,list · 前缀 prod_)...\n' "$$C_CYN$$C_BLD" "$$C_RST"; \
	NEZHA_HOME="$$tmp" $(NEZHA_BIN) cap-issue worker1 read,inspect,list prod_ | sed 's/^/      /'; \
	printf '  %b4/5%b 校验哈希链审计日志...\n' "$$C_CYN$$C_BLD" "$$C_RST"; \
	NEZHA_HOME="$$tmp" $(NEZHA_BIN) audit-verify | sed 's/^/      /'; \
	printf '  %b5/5%b 优雅关闭服务并清理临时目录...\n' "$$C_CYN$$C_BLD" "$$C_RST"; \
	NEZHA_HOME="$$tmp" $(NEZHA_BIN) stop | sed 's/^/      /'; \
	printf '\n  %b✓ 演示完成！运行 make install 后使用 nezha init && nezha start 即可开始正式使用%b\n\n' "$$C_BLD$$C_GRN" "$$C_RST"

install: $(BUILD_BINS)
	@mkdir -p "$(BINDIR)"
	$(Q)install -m 0755 $(VAULT_BIN) "$(BINDIR)/nezha-vault"
	@if [ -x "$(ADMIN_BIN)" ]; then install -m 0755 $(ADMIN_BIN) "$(BINDIR)/nezha-admin"; fi
	$(Q)install -m 0755 $(NEZHA_BIN) "$(BINDIR)/nezha"
	@$(UI_INIT); \
	printf '  %b✓%b 已安装到 %b%s%b\n' "$$C_GRN" "$$C_RST" "$$C_CYN" "$(BINDIR)/" "$$C_RST"; \
	case ":$$PATH:" in \
		*":$(BINDIR):"*) ;; \
		*) printf '  %b!%b 提示: 请将 %s 加入 PATH 后即可在任意目录运行 nezha\n' "$$C_YEL" "$$C_RST" "$(BINDIR)" ;; \
	esac

uninstall:
	$(Q)rm -f "$(BINDIR)/nezha-vault" "$(BINDIR)/nezha-admin" "$(BINDIR)/nezha"
	@$(UI_INIT); printf '  %b✓%b 已从 %s 卸载\n' "$$C_GRN" "$$C_RST" "$(BINDIR)/"

clean:
	$(Q)rm -rf $(BUILD)
	@$(UI_INIT); printf '  %b✓%b 已清理 %s/\n' "$$C_YEL" "$$C_RST" "$(BUILD)"

info:
	@$(UI_INIT); \
	printf '\n%b◆ 哪吒密库 · 构建环境%b\n' "$$C_BLD$$C_RED" "$$C_RST"; \
	printf '%b────────────────────────────────────────────────────%b\n' "$$C_DIM" "$$C_RST"; \
	printf '  %b%-12s%b %s/%s %b(target: %s, min macOS: %s)%b\n' "$$C_CYN" 'OS/Arch' "$$C_RST" "$(UNAME_S)" "$(UNAME_M)" "$$C_DIM" "$(ARCH)" "$(MACOS_MIN)" "$$C_RST"; \
	printf '  %b%-12s%b %s\n' "$$C_CYN" 'Compiler' "$$C_RST" "$(CC)"; \
	printf '  %b%-12s%b %s\n' "$$C_CYN" 'Go' "$$C_RST" "$(if $(filter 1,$(HAS_GO)),$(shell go version),未安装)"; \
	printf '  %b%-12s%b %s 个 .s 汇编源文件\n' "$$C_CYN" 'Sources' "$$C_RST" "$(words $(SRCS))"; \
	printf '  %b%-12s%b %s\n\n' "$$C_CYN" 'Install' "$$C_RST" "$(BINDIR)"

help:
	@$(UI_INIT); \
	printf '\n%b◆ NezhaVault · 哪吒密库%b %bMakefile%b\n' "$$C_BLD$$C_RED" "$$C_RST" "$$C_DIM" "$$C_RST"; \
	printf '%b────────────────────────────────────────────────────%b\n' "$$C_DIM" "$$C_RST"; \
	printf '\n%b构建%b\n' "$$C_BLD$$C_YEL" "$$C_RST"; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make build'     "$$C_RST" '构建汇编核心与 nezha-admin（默认目标，等同直接运行 make）'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make rebuild'   "$$C_RST" '清理 build/ 后完整重新构建'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make vault'     "$$C_RST" '仅构建 build/nezha-vault（AArch64 汇编核心）'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make admin'     "$$C_RST" '仅构建 build/nezha-admin（Go 命令行工具）'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make cross'     "$$C_RST" '交叉编译 darwin/linux/windows/freebsd (8 平台) 的 nezha-admin'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make package'   "$$C_RST" '打包 .tar.gz / .zip / .deb / .pkg / .nupkg / Homebrew Formula'; \
	printf '\n%b测试与检查%b\n' "$$C_BLD$$C_YEL" "$$C_RST"; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make demo'      "$$C_RST" '在临时目录一键演示 init/start/put/get/audit/stop'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make selftest'  "$$C_RST" '运行 SM3 / HMAC-SM3 / AES-256-GCM 向量自检'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make test'      "$$C_RST" '运行自检与 17 项原始 Unix 套接字集成测试'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make lint'      "$$C_RST" '检查中文文档、脚本、Python 与 Go 格式/vet'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make check'     "$$C_RST" '依次执行 lint 与 test'; \
	printf '\n%b安装与维护%b\n' "$$C_BLD$$C_YEL" "$$C_RST"; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make install'   "$$C_RST" '安装 nezha / nezha-vault / nezha-admin 到 ~/.local/bin'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make uninstall' "$$C_RST" '从安装目录卸载已安装的二进制'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make info'      "$$C_RST" '显示当前平台与工具链配置'; \
	printf '  %b%-16s%b %s\n' "$$C_CYN" 'make clean'     "$$C_RST" '删除 build/ 构建产物'; \
	printf '\n%b可选参数%b  %bVERBOSE=1%b 打印完整命令 · %bNO_COLOR=1%b 关闭配色 · %bPREFIX=DIR%b 安装目录 · %bMACOS_MIN=14.0%b\n\n' \
		"$$C_BLD" "$$C_RST" "$$C_CYN" "$$C_RST" "$$C_CYN" "$$C_RST" "$$C_CYN" "$$C_RST" "$$C_CYN" "$$C_RST"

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

ASFLAGS   := -arch $(ARCH) -mmacosx-version-min=$(MACOS_MIN) -Isrc -Isrc/common -c
LDFLAGS   := -arch $(ARCH) -mmacosx-version-min=$(MACOS_MIN) -nostartfiles -Wl,-e,_start

SRCS      := $(sort $(wildcard src/*/*.s))
OBJS      := $(patsubst src/%.s,$(BUILD)/obj/%.o,$(SRCS))
INCS      := src/common/sys.inc src/common/nezha.inc
GO_SRCS   := $(wildcard tools/nezha-admin/*.go) tools/nezha-admin/go.mod
HAS_GO    := $(shell command -v go >/dev/null 2>&1 && echo 1 || echo 0)
BUILD_BINS := $(VAULT_BIN) $(if $(filter 1,$(HAS_GO)),$(ADMIN_BIN))

Q := $(if $(filter 1,$(VERBOSE)),,@)

.DEFAULT_GOAL := build
.PHONY: all build rebuild vault admin go-tool selftest test lint docs-check check install uninstall clean info help

all: build

build: $(BUILD_BINS) ## 构建汇编核心（已安装 Go 时同时构建 nezha-admin）
	@printf '\n✓ 构建完成：\n'
	@printf '  • %-18s (%s) — AArch64 汇编核心\n' "$(VAULT_BIN)" "$$(du -h $(VAULT_BIN) | awk '{print $$1}')"
	@if [ -x "$(ADMIN_BIN)" ]; then \
		printf '  • %-18s (%s) — Go 命令行工具\n' "$(ADMIN_BIN)" "$$(du -h $(ADMIN_BIN) | awk '{print $$1}')"; \
	fi
	@printf '\n下一步：\n'
	@printf '  ./nezha init && ./nezha start   初始化并启动密库\n'
	@printf '  ./nezha put api_key "sk-1234"   写入秘密\n'
	@printf '  ./nezha get api_key             读取秘密\n'
	@printf '  make check                      运行全部检查与测试\n'
	@printf '  make help                       查看所有构建目标\n'

rebuild: clean build ## 清理后完整重新构建

vault: $(VAULT_BIN) ## 仅构建 AArch64 汇编核心 build/nezha-vault
	@printf '✓ 已就绪: %s (%s)\n' "$(VAULT_BIN)" "$$(du -h $(VAULT_BIN) | awk '{print $$1}')"

admin: $(ADMIN_BIN) ## 仅构建 Go 命令行工具 build/nezha-admin
	@printf '✓ 已就绪: %s (%s)\n' "$(ADMIN_BIN)" "$$(du -h $(ADMIN_BIN) | awk '{print $$1}')"

go-tool: admin

$(BUILD)/obj/%.o: src/%.s $(INCS)
	@if [ "$(UNAME_S)" != "Darwin" ] || [ "$(UNAME_M)" != "arm64" ]; then \
		echo "error: nezha-vault assembly core requires macOS arm64 (current: $(UNAME_S)/$(UNAME_M))" >&2; \
		echo "hint: run 'make admin' or 'make lint' on other platforms" >&2; \
		exit 1; \
	fi
	@mkdir -p $(dir $@)
	$(if $(filter 1,$(VERBOSE)),,@echo "AS  $<")
	$(Q)$(CC) $(ASFLAGS) $< -o $@

$(VAULT_BIN): $(OBJS)
	@mkdir -p $(BUILD)
	$(if $(filter 1,$(VERBOSE)),,@echo "LD  $@")
	$(Q)$(CC) $(LDFLAGS) -o $@ $(OBJS)

$(ADMIN_BIN): $(GO_SRCS)
	@if [ "$(HAS_GO)" != "1" ]; then \
		echo "error: 'go' not found in PATH; install Go to build nezha-admin" >&2; \
		exit 1; \
	fi
	@mkdir -p $(BUILD)
	$(if $(filter 1,$(VERBOSE)),,@echo "GO  $@")
	$(Q)cd tools/nezha-admin && CGO_ENABLED=0 go build -trimpath -o ../../$@ .

selftest: $(VAULT_BIN) ## 运行内置 SM3 / HMAC-SM3 / AES-256-GCM 向量自检
	$(Q)$(VAULT_BIN) selftest

test: $(BUILD_BINS) ## 运行自检与完整原始 Unix 套接字集成测试
	$(Q)$(VAULT_BIN) selftest
	$(Q)python3 tests/test_vault.py

docs-check: ## 检查中文文档存在性与相对链接
	$(Q)python3 tests/check_docs.py

lint: docs-check ## 运行文档、脚本、Python 语法与 Go 格式/静态检查
	$(Q)sh -n nezha
	$(Q)python3 -m py_compile tests/test_vault.py tests/check_docs.py
	@if [ "$(HAS_GO)" = "1" ]; then \
		cd tools/nezha-admin && \
		unfmt="$$(gofmt -l .)" && \
		if [ -n "$$unfmt" ]; then echo "unformatted Go files: $$unfmt" >&2; exit 1; fi && \
		go vet ./...; \
	fi
	@echo "✓ 静态检查通过"

check: lint test ## 运行全部静态检查与集成测试

install: $(BUILD_BINS) ## 安装二进制与 nezha 入口到 $(PREFIX)/bin（默认 ~/.local/bin）
	@mkdir -p "$(BINDIR)"
	$(Q)install -m 0755 $(VAULT_BIN) "$(BINDIR)/nezha-vault"
	@if [ -x "$(ADMIN_BIN)" ]; then install -m 0755 $(ADMIN_BIN) "$(BINDIR)/nezha-admin"; fi
	$(Q)install -m 0755 nezha "$(BINDIR)/nezha"
	@echo "✓ 已安装到 $(BINDIR)/（nezha / nezha-vault / nezha-admin）"

uninstall: ## 从 $(PREFIX)/bin 卸载已安装的二进制与 nezha 入口
	$(Q)rm -f "$(BINDIR)/nezha-vault" "$(BINDIR)/nezha-admin" "$(BINDIR)/nezha"
	@echo "✓ 已从 $(BINDIR)/ 卸载"

clean: ## 删除 build/ 构建产物
	$(Q)rm -rf $(BUILD)
	@echo "✓ 已清理 $(BUILD)/"

info: ## 显示当前工具链与构建配置
	@echo "OS/Arch:    $(UNAME_S)/$(UNAME_M) (target: $(ARCH), min macOS: $(MACOS_MIN))"
	@echo "CC:         $(CC)"
	@echo "Go:         $(if $(filter 1,$(HAS_GO)),$(shell go version),not installed)"
	@echo "ASM files:  $(words $(SRCS))"
	@echo "Install to: $(BINDIR)"

help: ## 显示帮助信息
	@echo "NezhaVault Makefile"
	@echo ""
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  make %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@echo ""
	@echo "变量: VERBOSE=1 | MACOS_MIN=14.0 | PREFIX=~/.local | CC=clang"

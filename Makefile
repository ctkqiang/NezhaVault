# NezhaVault（哪吒密库）构建脚本
#
# 用法:
#   make            构建 build/nezha-vault（如已安装 Go 则同时构建 build/nezha-admin）
#   make vault      仅构建 AArch64 汇编核心 build/nezha-vault
#   make admin      仅构建 Go 命令行工具 build/nezha-admin
#   make test       运行密码学自检与原始 Unix 套接字集成测试
#   make check      运行全部测试与中文文档检查
#   make clean      清理 build/ 构建产物
#   make VERBOSE=1  打印完整编译与链接命令

ifeq ($(origin CC),default)
CC := clang
endif
ARCH      ?= arm64
MACOS_MIN ?= 14.0
VERBOSE   ?= 0

BUILD     := build
VAULT_BIN := $(BUILD)/nezha-vault
ADMIN_BIN := $(BUILD)/nezha-admin

ASFLAGS   := -arch $(ARCH) -mmacosx-version-min=$(MACOS_MIN) -Isrc -Isrc/common -c
LDFLAGS   := -arch $(ARCH) -mmacosx-version-min=$(MACOS_MIN) -nostartfiles -Wl,-e,_start

SRCS      := $(sort $(wildcard src/*/*.s))
OBJS      := $(patsubst src/%.s,$(BUILD)/obj/%.o,$(SRCS))
GO_SRCS   := $(wildcard tools/nezha-admin/*.go) tools/nezha-admin/go.mod
HAS_GO    := $(shell command -v go >/dev/null 2>&1 && echo 1 || echo 0)

Q := $(if $(filter 1,$(VERBOSE)),,@)

.DEFAULT_GOAL := build
.PHONY: all build vault admin go-tool selftest test docs-check check clean help

all: build

build: $(VAULT_BIN) $(if $(filter 1,$(HAS_GO)),$(ADMIN_BIN))
	@echo "ready: $(VAULT_BIN)$(if $(filter 1,$(HAS_GO)), $(ADMIN_BIN))"

vault: $(VAULT_BIN)
	@echo "ready: $(VAULT_BIN)"

admin go-tool: $(ADMIN_BIN)
	@echo "ready: $(ADMIN_BIN)"

$(BUILD)/obj/%.o: src/%.s src/common/sys.inc src/common/nezha.inc
	@mkdir -p $(dir $@)
	$(if $(filter 1,$(VERBOSE)),,@echo "AS  $<")
	$(Q)$(CC) $(ASFLAGS) $< -o $@

$(VAULT_BIN): $(OBJS)
	@mkdir -p $(BUILD)
	$(if $(filter 1,$(VERBOSE)),,@echo "LD  $@")
	$(Q)$(CC) $(LDFLAGS) -o $@ $(OBJS)

$(ADMIN_BIN): $(GO_SRCS)
	@mkdir -p $(BUILD)
	$(if $(filter 1,$(VERBOSE)),,@echo "GO  $@")
	$(Q)cd tools/nezha-admin && go build -o ../../$@ .

selftest: $(VAULT_BIN)
	$(Q)$(VAULT_BIN) selftest

test: $(VAULT_BIN)
	$(Q)$(VAULT_BIN) selftest
	$(Q)python3 tests/test_vault.py

docs-check:
	$(Q)python3 tests/check_docs.py

check: test docs-check

clean:
	$(Q)rm -rf $(BUILD)
	@echo "cleaned $(BUILD)/"

help:
	@echo "NezhaVault Makefile targets:"
	@echo "  make / make build   构建汇编核心（及已安装 Go 时的 nezha-admin）"
	@echo "  make vault          仅构建 build/nezha-vault（AArch64 汇编核心）"
	@echo "  make admin          仅构建 build/nezha-admin（可选 Go 调用工具）"
	@echo "  make selftest       运行内置密码学向量自检"
	@echo "  make test           运行自检 + 原始 Unix 套接字集成测试"
	@echo "  make docs-check     检查中文文档与相对链接"
	@echo "  make check          运行 test + docs-check"
	@echo "  make clean          删除 build/ 目录"
	@echo "  选项: VERBOSE=1 打印完整命令 | MACOS_MIN=14.0 指定最低 macOS 版本"

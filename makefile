# NezhaVault -- zero-GUI 自托管秘密仓库与审计服务。
#
# 核心使用 AArch64 macOS 汇编编写，直接调用 Darwin 系统调用，仅链接 libSystem。
# 源码按 cli、crypto、daemon、handlers、net、proto、store、sys、audit 九个职责目录组织。

# ---------------------------------------------------------------------------
# Output styling
#   make             quiet build, colourised AS/LD lines when on a terminal
#   make VERBOSE=1   print the raw commands instead of the short labels
#   NO_COLOR=1       turn the colours off (https://no-color.org)
# ---------------------------------------------------------------------------

ESC  := $(shell printf '\033' 2>/dev/null)
RST  := $(if $(ESC),$(ESC)[0m)
RED  := $(if $(ESC),$(ESC)[31m)
GRN  := $(if $(ESC),$(ESC)[32m)
YEL  := $(if $(ESC),$(ESC)[33m)
BLU  := $(if $(ESC),$(ESC)[34m)
MAG  := $(if $(ESC),$(ESC)[35m)
CYA  := $(if $(ESC),$(ESC)[36m)

VERBOSE ?= 0

# true when the recipe's stdout is a terminal and NO_COLOR is unset
TTY = [ -t 1 ] && [ -z "$$NO_COLOR" ]

# $(call note,<colour>,<text>) -- informational line, plain when piped
note = @if $(TTY); then printf '%b%s%b\n' '$(1)' '$(2)' '$(RST)'; else printf '%s\n' '$(2)'; fi

# same as note but without the leading @, for use mid-command
note_inner = if $(TTY); then printf '%b%s%b\n' '$(1)' '$(2)' '$(RST)'; else printf '%s\n' '$(2)'; fi

# $(call step,<command>,<colour>,<label>) -- print <label> then run <command>
step = @if [ "$(VERBOSE)" = "1" ]; then printf '%s\n' '$(1)'; elif $(TTY); then printf '%b%s%b\n' '$(2)' '$(3)' '$(RST)'; else printf '%s\n' '$(3)'; fi; $(1)

# ---------------------------------------------------------------------------
# Toolchain
# ---------------------------------------------------------------------------

CC      ?= clang
ARCH    ?= arm64
BUILD   := build
BIN     := $(BUILD)/nezha-vault

ASFLAGS := -arch $(ARCH) -Isrc -Isrc/common -c -Wall -Wextra -Wno-unused-parameter
LDFLAGS := -arch $(ARCH) -nostartfiles -Wl,-e,_start -Wl,-platform_version,macos,26.0,26.0

SRCS := $(sort $(wildcard src/*/*.s))
OBJS := $(patsubst src/%.s,$(BUILD)/obj/%.o,$(SRCS))

.PHONY: all help build selftest test check docs-check go-tool clean

.DEFAULT_GOAL := help

help:
	@c=''; $(TTY) && [ -n "$(ESC)" ] && c='$(ESC)['; \
	r="$${c:+$${c}0m}"; b="$${c:+$${c}1m}"; d="$${c:+$${c}2m}"; \
	gr="$${c:+$${c}32m}"; cy="$${c:+$${c}36m}"; \
	sec() { printf '\n%b%s%b\n' "$$b$$gr" "$$1" "$$r"; }; \
	tgt() { printf '  %b%-12s%b %s\n' "$$cy$$b" "$$1" "$$r" "$$2"; }; \
	printf '%b%s%b\n' "$$b$$cy" 'NezhaVault · make' "$$r"; \
	printf '%b%s%b\n' "$$d" '──────────────────────────────────────────────────────────' "$$r"; \
	printf '\n  %busage%b     make <target> · VERBOSE=1 shows raw commands · NO_COLOR=1 disables colour\n' "$$b" "$$r"; \
	sec 'build'; \
	tgt build '构建 build/nezha-vault（AArch64 汇编核心）'; \
	tgt go-tool '构建可选的 Go 原始帧调用工具'; \
	sec 'check'; \
	tgt selftest '运行 SM3、AES-256 与 AES-256-GCM 内置向量'; \
	tgt test '运行原始 Unix 套接字集成测试套件'; \
	tgt check '依次执行 selftest 与 test'; \
	tgt docs-check '校验中文文档存在与相对链接完整性'; \
	sec 'other'; \
	tgt all '构建汇编核心'; \
	tgt clean '删除 build/ 构建产物'; \
	printf '\n%bsee README.md and docs/ARCHITECTURE.md for the full walkthrough%b\n' "$$d" "$$r"

all: build

build: $(BIN)

$(BUILD)/obj/%.o: src/%.s src/common/sys.inc src/common/nezha.inc
	@mkdir -p $(dir $@)
	$(call step,$(CC) $(ASFLAGS) $< -o $@,$(CYA),AS   $<)

$(BIN): $(OBJS)
	@mkdir -p $(dir $@)
	$(call step,$(CC) $(LDFLAGS) -o $@ $(OBJS),$(MAG),LD   $(BIN))

selftest: $(BIN)
	$(call step,$(BIN) selftest,$(BLU),SELF $(BIN))

test: $(BIN)
	$(call step,python3 tests/test_vault.py,$(BLU),TEST tests/test_vault.py)

check: selftest test

docs-check:
	$(call step,python3 tests/check_docs.py,$(BLU),DOCS tests/check_docs.py)

go-tool: build
	$(call step,cd tools/nezha-admin && go build -o ../../build/nezha-admin .,$(BLU),GO   tools/nezha-admin)

clean:
	@rm -rf $(BUILD)
	$(call note,$(YEL),removed $(BUILD)/)

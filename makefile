# NezhaVault 构建脚本：定义汇编编译、链接与测试目标。
# 所有目标使用本机 clang 与 arm64 Darwin 平台参数，不依赖第三方库。

CC = clang
ARCH = -arch arm64
ASMFLAGS = $(ARCH) -Isrc
SDK = $(shell xcrun --show-sdk-path)
LDFLAGS = $(ARCH) -nostartfiles -Wl,-e,_start -Wl,-platform_version,macos,26.0,26.0
SRCS = src/nezha_vector.s src/net.s src/handlers.s src/proto.s src/store_parse.s src/state.s src/audit.s src/sm3.s src/aes.s src/util.s src/data.s src/globals.s
OBJS = $(patsubst src/%.s,build/obj/%.o,$(SRCS))

# 声明所有伪目标，避免与同名文件冲突。
# build 生成可执行文件，check 组合自检、集成测试与可选 Go 工具构建。
.PHONY: build clean selftest test check go-tool

# 构建默认目标：编译并链接全部汇编源文件。
# 依赖 build/nezha-vault 规则完成目标文件生成与最终链接。
build: build/nezha-vault

# 模式规则：把每个汇编源文件编译为 build/obj 下的目标文件。
# 所有模块共享 nezha.inc 中的系统调用号、结构偏移与协议常量。
build/obj/%.o: src/%.s src/nezha.inc
	@mkdir -p build/obj
	$(CC) $(ASMFLAGS) -c $< -o $@

# 链接全部汇编目标文件并生成最终可执行文件。
# 入口符号为 _start，运行时通过系统调用与 libSystem 动态链接环境运行。
build/nezha-vault: $(OBJS)
	@mkdir -p build
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

# 删除全部构建产物与中间对象文件。
# 用于验证从干净源码重新构建。
clean:
	rm -rf build

# 运行内置 SM3、AES-256 与 AES-256-GCM 自检向量。
# 自检通过输出 selftest=ok，用于快速确认密码模块正确性。
selftest: build/nezha-vault
	./build/nezha-vault selftest

# 运行原始 Unix 套接字集成测试套件。
# 测试覆盖初始化、认证、秘密状态机、能力管理与审计流水线。
test: build/nezha-vault
	python3 tests/test_vault.py

# 组合检查目标：依次运行内置自检与集成测试。
# 用于在提交前验证核心密码与协议行为未发生回归。
check: selftest test

# 构建可选的 Go 原始二进制帧调用工具。
# 该工具仅作为非核心调用层，不参与汇编核心运行。
go-tool: build
	cd tools/nezha-admin && go build -o ../../build/nezha-admin .

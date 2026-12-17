CC = clang
ARCH = -arch arm64
ASMFLAGS = $(ARCH) -Isrc
SDK = $(shell xcrun --show-sdk-path)
LDFLAGS = $(ARCH) -nostartfiles -Wl,-e,_start -Wl,-platform_version,macos,26.0,26.0
SRCS = src/nezha_vector.s src/net.s src/handlers.s src/proto.s src/store_parse.s src/state.s src/audit.s src/sm3.s src/aes.s src/util.s src/data.s src/globals.s
OBJS = $(patsubst src/%.s,build/obj/%.o,$(SRCS))

.PHONY: build clean selftest test check go-tool

build: build/nezha-vault

build/obj/%.o: src/%.s src/nezha.inc
	@mkdir -p build/obj
	$(CC) $(ASMFLAGS) -c $< -o $@

build/nezha-vault: $(OBJS)
	@mkdir -p build
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

clean:
	rm -rf build

selftest: build/nezha-vault
	./build/nezha-vault selftest

test: build/nezha-vault
	python3 tests/test_vault.py

check: selftest test

go-tool: build
	cd tools/nezha-admin && go build -o ../../build/nezha-admin .

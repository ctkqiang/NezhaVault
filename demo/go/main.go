// NezhaVault Go 极简读取示例（调用 nezha-admin，零依赖）。
// 用法：go run ./demo/go testing | testing.1 [--raw]
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func getSecret(key string) (string, error) {
	bin := os.Getenv("NEZHA_ADMIN_BIN")
	if bin == "" {
		bin = "nezha-admin"
	}
	out, err := exec.Command(bin, "get", key, "--raw").Output()
	return string(out), err
}

func main() {
	raw, key := false, "testing"
	for _, a := range os.Args[1:] {
		if a == "--raw" {
			raw = true
		} else if !strings.HasPrefix(a, "-") {
			key = a
		}
	}
	val, err := getSecret(key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[go] error: %v\n", err)
		os.Exit(1)
	}
	if raw {
		fmt.Print(val)
	} else {
		fmt.Printf("[go] %s = %s\n", key, val)
	}
}

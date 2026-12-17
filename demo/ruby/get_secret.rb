#!/usr/bin/env ruby
# frozen_string_literal: true

# NezhaVault Ruby 极简读取示例（调用 nezha-admin，零依赖）。
# 用法：ruby demo/ruby/get_secret.rb testing | testing.1 [--raw]

BIN = ENV.fetch("NEZHA_ADMIN_BIN", "nezha-admin")

def get_secret(key)
  out = IO.popen([BIN, "get", key, "--raw"], &:read)
  raise "nezha-admin failed (exit #{$?.exitstatus})" unless $?.success?

  out
end

raw = ARGV.include?("--raw")
key = ARGV.find { |a| !a.start_with?("-") } || "testing"
val = get_secret(key)
raw ? $stdout.write(val) : puts("[ruby] #{key} = #{val}")

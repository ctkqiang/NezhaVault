# NezhaVault

NezhaVault is a self-hosted, zero-GUI secret vault engine with an AArch64 Assembly machine core. It is intended as a local/test/UAT and high-fan-out alternative to a hosted secret manager: no per-request cloud billing, no long-lived AWS access keys on workers, no JSON, no Rust, and no client SDKs. Callers in Go, C, C++, Python, or Flutter connect to a Unix domain socket and speak a raw binary frame protocol directly.

The machine core implements SM3, HMAC-SM3, PBKDF2-HMAC-SM3, AES-256-GCM, versioned secret state transitions, per-developer capability keys, master-key wrapping, explicit memory zeroing, an on-disk text store named `store.nezha`, and an append-only hash-chained audit log that is durably written before every reply.

## Build

Requirements: macOS on arm64, `clang`, `make`, `python3` (tests only). No third-party packages are required to build or run the vault.

```sh
make            # builds build/nezha-vault
make check      # selftest + raw-socket integration tests
make go-tool    # optional: Go raw-frame caller at build/nezha-admin
```

## Quick start

Install (interactive passphrase like ssh, echo off, confirmed):

```sh
./build/nezha-vault init --store store.nezha --iterations 200000
```

Or non-interactively with a passphrase on a file descriptor:

```sh
printf 'correct horse battery staple\n' | \
  ./build/nezha-vault init --store store.nezha --passphrase-fd 0
```

`init` prints the one-time admin capability. The key is 32 raw bytes shown as 64 lowercase hex characters; decode it to raw bytes before using it as an HMAC-SM3 key:

```text
vault=default
admin_cap_id=0123456789abcdef
admin_cap_key=<64 hex characters>
```

Run:

```sh
exec 3<passphrase.txt
./build/nezha-vault serve --store store.nezha --socket nezha.sock --passphrase-fd 3
```

Without `--passphrase-fd`, `serve` prompts on the terminal. The socket is created with mode `0600`. `store.nezha` is a text key/value file; the audit log is `store.nezha.audit`.

Check the crypto vectors without starting a server:

```sh
./build/nezha-vault selftest
```

## CLI summary

```text
nezha-vault init     [--store PATH] [--vault ID] [--iterations N] [--passphrase-fd FD]
nezha-vault serve    [--store PATH] [--socket PATH] [--passphrase-fd FD]
nezha-vault selftest
```

Defaults: `--store store.nezha`, `--socket nezha.sock`, `--vault default`, `--iterations 100000`, `--passphrase-fd -1` (terminal prompt).

Exit codes: `0` success, `2` store missing/passphrase failure, `4` store integrity/malformed failure, `5` audit verification failure, `6` socket setup failure, `11` audit fail-stop, `17` commit fail-stop.

## Feature summary

- **Zero-GUI machine protocol**: 48-byte request header, auth block, TLV body; 32-byte response header, TLV body. Keep-alive and pipelined frames are supported. See [docs/WIRE_PROTOCOL.md](docs/WIRE_PROTOCOL.md).
- **Versioned secrets**: every `PUT` creates a new monotonic version; the single active version is served by default. Deprecated versions require explicit version selection plus `SCOPE_DEPRECATED_OK`. Revoked versions are crypto-shredded. See [docs/STATE_MACHINE.md](docs/STATE_MACHINE.md).
- **Safe inspection**: `INSPECT` and `LIST` return metadata only (state, timestamps, last-4 bytes, SM3 digests, version numbers); plaintext is never returned by inspection.
- **Capability model**: an admin capability grants scoped developer capabilities (operation bitmask, secret-name prefix, optional expiry). Capability keys are 32 random bytes, stored wrapped under the master-derived wrap key, authenticated per request with HMAC-SM3, replay-protected, and revocable/rotatable. See [docs/KEYS_AND_CAPABILITIES.md](docs/KEYS_AND_CAPABILITIES.md).
- **Master key separation**: the passphrase-derived key hierarchy wraps per-version data encryption keys (`K_wrap`), authenticates the store (`K_meta`), and chains the audit log (`K_audit`). The master key is never transmitted, never used as a bulk plaintext dump, and is zeroized after subkeys are derived.
- **SM3 key/value digest**: each stored secret version records `SM3(hex(name) : hex(value))` as its stable digest metadata. See [docs/STORE_FORMAT.md](docs/STORE_FORMAT.md).
- **Encryption**: per-version random 256-bit DEK, AES-256-GCM with bound metadata AAD; DEK wrapped under `K_wrap`; passphrase stretched with PBKDF2-HMAC-SM3 and mixed with a stored random salt and an encrypted random pepper.
- **Immutable pre-reply audit**: every allowed or denied request is appended to a hash-chained, HMAC-authenticated audit log and `fsync`ed before any reply bytes are sent. Failures are fail-stop. See [docs/AUDIT_PIPELINE.md](docs/AUDIT_PIPELINE.md).
- **Pure Assembly core**: raw Darwin syscalls, ARMv8 AES instructions, software SM3/GHASH, explicit `secure_zero` wiping of keys, plaintext temporaries, request frames, and response buffers. No libc except the link-time `readpassphrase` helper for no-echo terminal input.

## Repository layout

```text
src/nezha.inc          shared constants and syscall macro
src/nezha_vector.s     entry point, CLI, init/unlock/serve lifecycle, selftest
src/net.s              Unix socket setup, poll reactor, framing/connection state
src/proto.s            TLV codec, TLV request parser, auth verification
src/handlers.s         request orchestrator, all opcode handlers, staging helpers
src/state.s            in-memory secret/cap model, line builder, store serializer
src/store_parse.s      store.nezha parser, MAC verification, normalization
src/audit.s            audit record append, chain verifier, reader helpers
src/sm3.s              SM3, HMAC-SM3, PBKDF2-HMAC-SM3, SM3 KV digest, RNG
src/aes.s              AES-256 key schedule, AES-256-GCM encrypt/decrypt, GF(2^128)
src/util.s             memory, hex, decimal, big-endian, syscall I/O helpers
src/data.s             static cryptographic labels and constants
src/globals.s          process-wide key/state/connection arenas
tests/test_vault.py    raw-socket integration and offline store/audit checks
tools/nezha-admin/     optional Go raw-frame caller/tooling (non-core, no SDK)
docs/                  architecture, protocol, state machine, keys, audit, store
```

## Optional Go caller

`tools/nezha-admin` is a small Go program that speaks raw `NZV1` frames over the Unix socket using its own SM3/HMAC-SM3 implementation. It is a caller/tooling layer only; the core never depends on Go and no SDK is installed.

```sh
make go-tool
./build/nezha-admin --socket nezha.sock --admin-id <id> --admin-key <64hex> get --name api_key
```

## Limits (compile-time core configuration)

| Item | Limit |
|---|---|
| Secret values | 4096 bytes |
| Secret name / prefix / dev id | 64 / 64 / 31 bytes (`[a-z0-9_-]`) |
| Secrets stored | 64 |
| Versions per secret | 8 (v1..v8) |
| Capabilities stored | 128 |
| Request/response frame | 8192 bytes |
| Concurrent connections | 4096 (single-process poll reactor) |
| Audit tail page | 32 records |
| PBKDF2 iterations | configurable 1..5,000,000 (default 100,000) |
| Auth timestamp window | ±300 seconds |
| Replay cache | 1024 nonces per process |

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — machine-core structure, lifecycle, memory model, crypto core, commit pipeline, scaling and threat model.
- [docs/WIRE_PROTOCOL.md](docs/WIRE_PROTOCOL.md) — complete binary protocol specification.
- [docs/STATE_MACHINE.md](docs/STATE_MACHINE.md) — version states, transitions, invariants and error semantics.
- [docs/KEYS_AND_CAPABILITIES.md](docs/KEYS_AND_CAPABILITIES.md) — passphrase, key hierarchy, AAD labels, capability grants, scopes, replay controls.
- [docs/AUDIT_PIPELINE.md](docs/AUDIT_PIPELINE.md) — record layout, chain construction, pre-reply durable pipeline, fail-stop policy.
- [docs/STORE_FORMAT.md](docs/STORE_FORMAT.md) — `store.nezha` text format, `key=value` lines, SM3 KV digest, integrity seal, atomic updates.

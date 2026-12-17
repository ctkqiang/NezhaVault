# NezhaVault Machine-Core Architecture

## 1. Purpose and constraints

NezhaVault is a local, self-hosted secret vault that replaces cloud secret-manager traffic for test/UAT fleets and high-fan-out worker pools (for example 3,000+ serverless workers). It removes recurring per-secret/per-request billing and avoids placing long-lived cloud access keys in worker environments.

Hard constraints of the design:

- **Assembly machine core**: the vault process is AArch64 assembly, linked only against the platform `libSystem` stub because macOS requires a dynamic executable; sockets, file I/O, RNG, time and crypto paths use direct Darwin syscalls, with the libSystem `readpassphrase` helper used only for no-echo terminal passphrase entry.
- **No Rust, no JSON, no SDKs**: the wire protocol is fixed binary framing with big-endian integers and TLV payloads; the persistent store is a line-oriented text `key=value` file with extension `.nezha`; callers in Go, C, C++, Python, or Flutter speak the raw frames directly.
- **Zero GUI**: operator interaction is limited to installation/unlock passphrase entry (terminal with echo off, like ssh) and machine-readable socket traffic.
- **Default-deny**: every request except `HELLO` requires an authenticated capability, a scope bit, and a name-prefix match where applicable.
- **Metadata-only inspection**: inspection never returns plaintext; only the last four value bytes, timestamps, state and SM3 digests are visible.
- **Durable audit before reply**: every allowed or denied action is appended to a hash-chained, HMAC-authenticated audit log and `fsync`ed before reply bytes are written. If the core cannot audit or commit, it fails closed.

## 2. High-level topology

```text
 Go / C / C++ / Python / Flutter callers (raw binary frames)
                               |
                         AF_UNIX stream
                               |
 +-----------------------------v----------------------------------+
 |                    NezhaVault machine core                     |
 |                                                                |
 |  net.s        poll reactor, 4096 connection slots, framing     |
 |  proto.s      TLV codec, canonical HMAC-SM3 auth verification |
 |  handlers.s   request orchestrator, op handlers, staging       |
 |  state.s      secret/capability arenas, store serializer      |
 |  store_parse.s store.nezha parser + seal verification         |
 |  audit.s      append-only chained audit, verification, reads   |
 |  sm3.s        SM3, HMAC-SM3, PBKDF2-HMAC-SM3, KV digest, RNG  |
 |  aes.s        AES-256 key schedule, AES-256-GCM, GHASH         |
 |  util.s       memory, hex, decimal, big-endian, syscall I/O    |
 +--------------+------------------------------+------------------+
                |                              |
          store.nezha (text KV)         store.nezha.audit (binary chain)
```

## 3. Process lifecycle

### 3.1 Installation (`init`)

1. Parse CLI options and defaults (`store.nezha`, vault id `default`, KDF iterations `100000`).
2. Refuse if `store.nezha` exists or `<store>.audit` exists (only `ENOENT` proceeds; other open errors fail).
3. Read the passphrase without echo and confirm it (terminal helper `readpassphrase`, or one line from `--passphrase-fd`). Minimum length 8 bytes.
4. Generate random 32-byte `salt`, 32-byte `pepper`, nonces and the admin capability secret.
5. Derive `K_pw = PBKDF2-HMAC-SM3(passphrase, salt, iterations, 32)`.
6. Compute `verifier = SM3("nezha-verify-v1" || salt || K_pw)`.
7. Encrypt `pepper` under `K_pw` with AES-256-GCM (AAD `"nezha-pepper-v1"`) and store nonce/ct/tag.
8. Derive `K_master = HMAC-SM3(K_pw, "nezha-master-v1" || salt || pepper)` and subkeys `K_wrap`, `K_audit`, `K_meta` (Section 5).
9. Compute `master_fp = SM3("nezha-master-fp-v1" || K_master)`.
10. Zeroize `K_pw`, `pepper`, `K_master`, passphrase buffer.
11. Clear in-memory state, create the admin capability (dev `"admin"`, kind admin, scopes `0x07ff`, no expiry, no prefix), wrap its 32-byte secret under `K_wrap`.
12. Serialize and seal `store.nezha` through the staging writer (write `<store>.tmp`, `fsync`, rename), create empty `<store>.audit`.
13. Print `vault=<id>`, `admin_cap_id=<16hex>`, `admin_cap_key=<64hex>` once to stdout; wipe the line buffer and secret stack.

### 3.2 Service startup (`serve`)

1. Map `store.nezha` read-only.
2. Parse header fields and records; reject malformed syntax.
3. Read the passphrase, derive `K_pw`, verify `verifier` in constant time.
4. Decrypt `pepper`; derive `K_master`; verify `master_fp`.
5. Derive subkeys `K_wrap`, `K_audit`, `K_meta`; zeroize `K_pw`, `pepper`, `K_master`, passphrase.
6. Verify the store seal `meta.mac` over all bytes before the final `meta.mac=` line, requiring the seal line to be exactly the final 74 bytes.
7. Open/create `<store>.audit`, verify the entire audit chain under `K_audit`; recover head sequence and head hash. Refuse to start on any malformed record or broken link.
8. Set up the Unix socket: unlink a stale path only if it is a socket, bind, `chmod 0600`, listen, non-blocking mode.
9. Enter the poll reactor.

### 3.3 Shutdown

`SHUTDOWN` (admin capability) is staged like any request: response body is built, audit record is appended and `fsync`ed, response is written, and only after the write completes does the server stop: close listener and audit fd, unlink the socket, zeroize key material, exit 0.

## 4. Machine-core modules and data structures

### 4.1 Secret arena

`g_secrets` is a fixed arena of `MAX_SECRETS` (64) records. Each record holds:

- `name[64]`, `used`, `version_count` (also the highest version number ever assigned), `active_version` (0 if none);
- an array of `MAX_VERSIONS` (8) version records (8192-byte stride).

A version record holds version number, state, created/changed timestamps, last4, 32-byte SM3 KV digest, ciphertext length, 12-byte nonce, ciphertext buffer (4096), 16-byte GCM tag, and wrapped-DEK envelope (12-byte nonce, 32-byte wrapped DEK, 16-byte tag). Only ciphertext is kept in the arena; plaintext exists only in transient wiped buffers.

### 4.2 Capability arena

`g_caps` holds `MAX_CAPS` (128) records of 256 bytes: id (16 ASCII hex), dev id, kind (dev/admin), scopes, created, expires, state, prefix, fingerprint (`SM3("nezha-cap-fp-v1" || cap_secret)`), and wrapped secret (nonce12 + ct32 + tag16). Raw capability secrets are never stored.

### 4.3 Connection slab

`g_conns` has `MAX_CONNS` (4096) slots of 16448 bytes: fd, state (free/read/write), read accumulator, response length/sent counters, peer uid slot, flags, 8192-byte read buffer, 8192-byte write buffer. A slot is zeroized on close and on reuse.

### 4.4 Request scratch

`_g_req` is a 160-byte decoded request structure holding pointers/lengths into the current connection read buffer for `NAME`, `VALUE`, `DEV_ID`, `NAME_PREFIX`, `CAP_ID`, `VERSION`, `SCOPES`, `EXPIRES`, audit sequence/count and presence flags.

## 5. Cryptographic core

### 5.1 Primitives implemented in assembly

- **SM3** (GB/T 32905-2016): full compression, streaming update/final, verified against `SM3("abc") = 66c7f0f4...` and 64-byte inputs.
- **HMAC-SM3**: RFC 2104 construction with 64-byte block size and constant-time verification.
- **PBKDF2-HMAC-SM3**: one 32-byte output block; optimized with precomputed inner/outer state templates and two SM3 compressions per iteration after the block 1 setup.
- **AES-256**: scalar key expansion, ARMv8 `AESE`/`AESMC` round instructions with the correct key-order mapping for ARM round-key semantics.
- **AES-256-GCM**: 96-bit nonce, `J0 = nonce || 0x00000001`, 32-bit counter increments, GHASH over AAD and ciphertext with bitwise GF(2^128) multiplication, 128-bit tag comparison in constant time.
- **CSPRNG**: Darwin `getentropy` syscall for all salts, keys, nonces and capability secrets.
- **SM3 KV digest**: `SM3(hex(key) : hex(value))` where both key and value are lower-case hex-encoded and separated by ASCII `:`.

### 5.2 Key hierarchy

- `K_pw = PBKDF2-HMAC-SM3(passphrase, salt, iterations, 32)`
- `verifier = SM3("nezha-verify-v1" || salt || K_pw)`
- `pepper`: 32 random bytes, stored AES-256-GCM encrypted under `K_pw`, AAD `"nezha-pepper-v1"`
- `K_master = HMAC-SM3(K_pw, "nezha-master-v1" || salt || pepper)`
- `master_fp = SM3("nezha-master-fp-v1" || K_master)`
- `K_wrap  = HMAC-SM3(K_master, "nezha-wrap-v1")`
- `K_audit = HMAC-SM3(K_master, "nezha-audit-v1")`
- `K_meta  = HMAC-SM3(K_master, "nezha-meta-v1")`

`K_wrap` wraps per-version random 32-byte DEKs and 32-byte capability secrets. `K_meta` authenticates the store seal. `K_audit` authenticates audit entry hashes. The master key itself never leaves the process, is never accepted as a wire credential, and is not an API that dumps all secrets. The admin capability is a separate 32-byte token whose HMAC authenticates control requests; it is stored wrapped under `K_wrap`.

Full AAD encodings and capability scope rules are in [KEYS_AND_CAPABILITIES.md](KEYS_AND_CAPABILITIES.md).

## 6. Request processing pipeline

For each complete frame on a connection:

1. **Reset scratch** (`_g_req`, response builder length, audit target fields, authenticated cap index, stage flag, status).
2. **Header parse** (`magic`, proto, opcode, flags, lengths, request id, timestamp, nonce). `request_id` is captured before validation so malformed frames still echo it.
3. **Auth envelope decode** and **audit identity construction** (`anon`, `admin:<principal>`, `dev:<principal>:<cap_id>`). Malformed envelopes become `E_PROTO` with `who=anon`.
4. **TLV parse** into `_g_req`; validate names/ids/prefixes/cap ids and reject duplicate known tags. Unknown tags are skipped.
5. **Authentication** for non-HELLO: capability lookup, kind check, principal equality, state/expiry checks, unwrap capability secret with `K_wrap` and verify fingerprint, verify HMAC-SM3 over the canonical transcript, check timestamp window, check/record nonce in the replay ring.
6. **Authorization**: required scope bit via opcode table; for secret ops, capability name-prefix match.
7. **Dispatch** to the opcode handler. Read-only handlers build the response body. Mutating handlers:
   - snapshot the secret + capability arenas (`_state_backup`),
   - apply the transition in memory,
   - stage a complete new store image to `<store>.tmp` and `fsync` it (`_store_stage`),
   - set the stage flag.
8. **Outcome finalization**:
   - If success: decision=ALLOW, reason=0. If the TLV response overflowed, convert to `E_LIMIT` and restore/unlink the staged mutation.
   - If denied: decision=DENY, reason=status; restore snapshot and unlink staged file if any; replace body with `TAG_REASON` u16.
9. **Durable audit**: build the audit record from global who/what(name)/version/when(now)/status, append and `fsync`. Failure triggers `_fatal_exit(11)` (fail-stop, no reply).
10. **Commit**: for allowed staged mutations, atomically `rename(<store>.tmp, store.nezha)`. Rename failure triggers `_fatal_exit(17)` (fail-stop, no reply). Read-only successes skip commit.
11. **Reply**: write the 32-byte response header (including `audit_seq`) and body into the connection write buffer, reassemble by the reactor, zeroize the response body and write buffer after transmission, then shift any pipelined leftover frames and process the next complete frame.

This ordering gives the pre-reply invariant: no allowed or denied response bytes are sent until the corresponding audit record is durable. See [AUDIT_PIPELINE.md](AUDIT_PIPELINE.md) for the proof-oriented description.

## 7. Reactor and concurrency model

- Single process, single event loop using `poll(2)` through direct syscall.
- Listening socket and accepted client sockets are non-blocking; `SO_NOSIGPIPE` is set on accepted sockets to avoid process termination on peer close.
- The poll set is rebuilt per iteration from the 4096-slot connection slab; a slot is never reused without zeroization.
- Read paths accumulate into per-connection 8192-byte buffers, validate the 48-byte header as soon as it is available, detect total frame size, and dispatch only when the complete frame is present.
- Up to 4096 simultaneous keep-alive connections are supported. This covers bursts from 3000+ serverless workers while avoiding thread-per-connection overhead. Per-request `fsync` for audit durability is the dominant throughput cost; scale-out can shard vault instances by secret namespace or replace per-record fsync with group-commit barriers that still complete before replies.
- Pipelined frames on one connection are processed in order. Consumed request bytes are explicitly zeroized before leftover bytes are moved to the front of the read buffer. Responses are written fully before the next pipelined frame is processed.
- Protocol violations (`bad magic`, bad proto, oversized lengths) generate an audited `E_PROTO` response, mark the connection close-after-write, and zeroize the accumulated read buffer.

## 8. Memory zeroization

The core treats zeroization as part of the cryptographic contract rather than an optimization:

- `secure_zero` performs explicit stores (zero-register 64-bit loop plus byte tail) followed by `dmb ishst`, and is used on:
  - passphrase buffer, `K_pw`, `K_master`, `pepper`, pepper ciphertext/nonce/tag copies on shutdown/fail-stop;
  - stack-local DEK, AAD buffers, HMAC context, capability secret and computed MAC buffers in encrypt/decrypt/auth paths;
  - decrypted plaintext scratch (`g_secret_tmp`), response body builder (`g_resp_body`), and per-connection write buffer after transmission;
  - consumed request frame bytes in the connection read buffer after processing;
  - capability secret copies after response construction and after auth unwrap;
  - init output line buffer containing admin key hex and the temporary secret stack;
  - connection slot and its buffers on close.
- All ciphertext/key-wrap state in the long-lived arenas is either ciphertext or wrapped key material; raw DEKs, raw capability secrets, and plaintext exist only in transient wiped buffers on the stack or designated scratch globals.
- On fatal audit or commit failure, `_fatal_exit` zeroizes key material and all pepper envelope buffers before exiting.

Deployments should disable swap or use encrypted swap for the host; the core does not rely on swapping behavior for its confidentiality properties.

## 9. Persistence and atomic update protocol

- `store.nezha` is a self-contained text file with `key=value` lines, no JSON, ending with a single `meta.mac=` line.
- Updates never edit the live store in place. The core serializes the entire next state to `<store>.tmp` (mode 0600), updating an HMAC-SM3 seal context line by line, finalizes `meta.mac`, `fsync`s the temp file, then performs the audit append/fsync, then `rename(2)`s the temp file over `store.nezha`.
- Read-only operations and denied operations never touch the store.
- Loading verifies syntax, header fields, record field bounds, the store seal (over all bytes preceding the final 74-byte `meta.mac=` line), then reconstructs derived fields (`active_version` from version states) and the audit chain before serving.
- Full field definitions and the exact SM3 KV digest formula are in [STORE_FORMAT.md](STORE_FORMAT.md).

## 10. Scaling, portability, and operational notes

- **Scale**: the core is designed for thousands of sequential and hundreds-to-thousands of concurrent local workers; connections are cheap buffers, not threads. Request bodies and secrets are bounded small values (4096 bytes), keeping per-connection memory at ~16.5 KB.
- **Portability**: `nezha.inc` isolates syscall numbers and ABI constants. The only platform-specific instructions are ARMv8 AES (`aese`/`aesmc`); SM3, GHASH, PBKDF2 and framing are architecture-neutral assembly logic. A Linux port requires a syscall table/ABI shim for Darwin-specific `getentropy`, `stat` layout, and socket option names.
- **Operations**: run one process per trust domain/store; keep the vault user separate from callers where possible; protect the Unix socket by directory permissions and mode 0600; supply the passphrase through a terminal or a protected file descriptor (`--passphrase-fd`) for service managers; back up both `store.nezha` and the audit log; use graceful `SHUTDOWN` for maintenance (if killed by a signal, the next start removes a stale socket path only when it is a socket file).

## 11. Threat model summary

Protected:

- **Store at rest**: theft of `store.nezha` does not reveal plaintext secrets without the passphrase; salt is stored but pepper is encrypted under the passphrase-derived key; all secret values and DEKs are AES-256-GCM encrypted and metadata-bound with AAD.
- **Unauthorized callers**: local socket mode 0600 plus per-request HMAC-SM3 capability authentication, scopes, prefixes, expiry, timestamp and replay checks.
- **Capability leakage**: developer capabilities cannot exceed their grant; revocation/rotation zeroizes wrapped capability keys; rotation invalidates the old id.
- **Tampering**: store edits fail the `K_meta` seal; audit edits/truncation/reordering fail the SM3 chain and `K_audit` MACs.
- **Bulk exfiltration via inspection**: inspect/list only expose metadata and digests; no bulk plaintext endpoint exists; individual reads are scope-checked and audited.
- **Crash consistency**: staged temp file + fsync, audit fsync before reply, atomic rename; startup rejects broken stores or audit chains.

Out of scope / residual risks:

- A compromised host or same-user process with debugger access can inspect process memory while unlocked; the core mitigates persistence with zeroization but cannot defeat a privileged attacker.
- The admin capability is a bearer token; if captured, it grants control until the store is re-installed or the capability is protected. Keep it offline and audit its use.
- AF_UNIX transport is local-only and unencrypted at the OS level; any TCP gateway is outside this core and must provide its own authenticated encryption.
- Denial of service by a local user with socket access is limited by capability auth but not fully prevented.

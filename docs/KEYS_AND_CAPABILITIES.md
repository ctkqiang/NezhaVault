# Keys, Passphrase, and Capability Model

NezhaVault separates four roles:

1. **Passphrase** — human secret entered at installation and on every service start (ssh-style, no echo).
2. **Master key and derived subkeys** — process-internal key hierarchy derived from the passphrase, random salt, and encrypted random pepper. Never sent over the socket.
3. **Admin capability** — a 32-byte bearer credential issued once at install that authenticates control operations (secret writes/state changes, capability management, audit reads, shutdown). It does not expose the master key and cannot bulk-dump plaintext.
4. **Developer capabilities** — 32-byte credentials issued by an admin capability with an operation scope bitmask, optional secret-name prefix, and optional expiry.

## 1. Passphrase and installation secrets

At `init`:

- The operator enters a passphrase with terminal echo disabled and confirms it (or supplies one line through `--passphrase-fd`). The core requires at least 8 bytes.
- `salt`: 32 random bytes from `getentropy`, stored in plaintext in `store.nezha`.
- `pepper`: 32 random bytes from `getentropy`, never stored in plaintext. It is encrypted under `K_pw` with AES-256-GCM using a random 12-byte nonce and AAD `"nezha-pepper-v1"`; nonce, ciphertext (32 bytes) and tag (16 bytes) are stored.
- `iterations`: PBKDF2-HMAC-SM3 iteration count (default 100000, accepted 1..5,000,000).

The passphrase itself is never written to the store or audit log. After deriving subkeys, the passphrase, `K_pw`, `pepper` and `K_master` copies are explicitly zeroized.

## 2. Key hierarchy

All hash/HMAC primitives are SM3 / HMAC-SM3 (64-byte block, 32-byte output). `||` is byte concatenation; numeric encodings are big-endian.

```text
K_pw      = PBKDF2-HMAC-SM3(passphrase, salt, iterations, 32)
verifier  = SM3("nezha-verify-v1" || salt || K_pw)
K_master  = HMAC-SM3(K_pw, "nezha-master-v1" || salt || pepper)
master_fp = SM3("nezha-master-fp-v1" || K_master)
K_wrap    = HMAC-SM3(K_master, "nezha-wrap-v1")
K_audit   = HMAC-SM3(K_master, "nezha-audit-v1")
K_meta    = HMAC-SM3(K_master, "nezha-meta-v1")
```

Exact ASCII labels and lengths used by the core:

| Label | Length | Used for |
|---|---|---|
| `nezha-verify-v1` | 15 | passphrase verifier prefix |
| `nezha-master-v1` | 15 | master key derivation prefix |
| `nezha-wrap-v1` | 13 | `K_wrap` subkey label and wrapped-DEK AAD prefix |
| `nezha-audit-v1` | 14 | `K_audit` subkey label |
| `nezha-meta-v1` | 13 | `K_meta` subkey label |
| `nezha-master-fp-v1` | 18 | master fingerprint prefix |
| `nezha-pepper-v1` | 15 | pepper encryption AAD |
| `nezha-cap-wrap-v1` | 17 | capability wrap AAD prefix |
| `nezha-cap-fp-v1` | 15 | capability fingerprint prefix |
| `nezha-sec-v1` | 12 | secret value encryption AAD prefix |

Verification during unlock: derive `K_pw`, recompute `verifier` and compare in constant time; decrypt `pepper`, derive `K_master`, recompute `master_fp` and compare; derive subkeys; wipe working keys. A tampered salt/verifier/pepper fails unlock or the later store seal.

### Master-key separation

- `K_master` is never transmitted on the wire, never accepted as a request credential, and never written to disk.
- The master key is used only to derive `K_wrap`, `K_audit`, and `K_meta`; after derivation the in-memory `K_master` is zeroized.
- `K_wrap` wraps per-version data encryption keys (DEKs) and capability secrets. It does not directly encrypt every secret value; each version has its own random 256-bit DEK.
- No opcode returns `K_master`, `K_wrap`, `K_audit`, `K_meta`, `pepper`, or a bulk list of plaintext secrets. `SECRET_LIST` and `SECRET_INSPECT` return metadata only. `SECRET_GET` returns exactly one secret version per request and is scope-checked and audited.

## 3. Secret encryption

For each new secret version (`name`, `version`, `created` Unix timestamp):

1. Generate a random 32-byte DEK and a random 12-byte wrap nonce.
2. Build wrapped-DEK AAD:
   ```text
   "nezha-wrap-v1" || name_bytes || 0x00 || be32(version) || be64(created)
   ```
3. Encrypt the DEK under `K_wrap` with AES-256-GCM. Store `wrap_nonce(12) || wrapped_dek(32) || wrap_tag(16)`.
4. Generate a random 12-byte value nonce.
5. Build value AAD:
   ```text
   "nezha-sec-v1" || name_bytes || 0x00 || be32(version) || be64(created)
   ```
6. Encrypt the plaintext value under the DEK with AES-256-GCM. Store `nonce(12) || ciphertext || tag(16)` and `ct_len`.
7. Compute `digest = SM3(hex(name_bytes) || ":" || hex(value_bytes))` with lower-case hex encoding of both raw byte strings. Store as `sm3=`.
8. Store `last4`: the last 4 bytes of the value if `len >= 4`, otherwise ASCII `****`.

AAD binding prevents swapping ciphertext between names/versions/timestamps. Decryption re-derives the AAD from authenticated store metadata after store MAC verification, and any tag mismatch returns `E_INTERNAL`.

## 4. Capability record

A capability is a control-plane credential distinct from the master key.

| Field | Size | Notes |
|---|---|---|
| cap_id | 16 ASCII chars | 8 random bytes encoded lowercase hex; collision retried |
| dev_id | <= 31 chars + NUL | `[a-z0-9_-]`; admin capability uses `"admin"` |
| kind | 1 byte | 1 developer, 2 admin |
| scopes | u32 | subset of `0x07FF`; admin has `0x07FF` |
| created | u64 | Unix seconds |
| expires | u64 | Unix seconds; 0 = never; must be 0 or future on issue |
| state | u8 | 1 active, 2 revoked |
| prefix | <= 64 chars | empty = all names; otherwise secret name must start with prefix |
| fp | 32 bytes | `SM3("nezha-cap-fp-v1" || cap_secret)` |
| wrapped | 60 bytes | AES-256-GCM under `K_wrap`: `nonce(12) || ct(32) || tag(16)` |

Capability wrap AAD:

```text
"nezha-cap-wrap-v1" || cap_id_bytes(16 ASCII) || dev_id_bytes (no trailing NUL)
```

At `init`, an admin capability is created with `dev="admin"`, `kind=2`, `scopes=0x07FF`, `expires=0`, empty prefix. Its 32-byte secret is wrapped under `K_wrap`; the raw id and secret are printed once to stdout (`admin_cap_id=<16 hex>`, `admin_cap_key=<64 hex of 32 raw bytes>`). Operators must hex-decode the key before using it as an HMAC key.

## 5. Authentication protocol

Every non-HELLO request carries an auth block (see WIRE_PROTOCOL.md). Verification:

1. Validate envelope: `auth_type` in {1,2}, `scheme=1`, `auth_len = 40 + principal_len + key_id_len`, `principal_len <= 64`, `key_id_len = 16`.
2. Look up an active capability record by `key_id`.
3. Require kind match: type 1 -> admin kind, type 2 -> developer kind.
4. Require `principal` equals the capability's stored `dev_id` (byte-for-byte and length).
5. If state is revoked -> `E_CAP_REVOKED`.
6. If `expires != 0` and `now > expires` -> `E_EXPIRED`.
7. Require `|now - timestamp| <= 300` seconds -> otherwise `E_EXPIRED`.
8. Unwrap the capability secret using `K_wrap` and the record's AAD; verify the fingerprint against stored `fp`.
9. Verify the request MAC in constant time:
   ```text
   HMAC-SM3(cap_secret,
       header[0..47] || auth_prefix[0..7] || principal || key_id || body)
   ```
   Any mismatch -> `E_AUTH`.
10. Replay check: scan a 1024-entry ring cache for a previous `(key_id, nonce)` pair; a hit returns `E_REPLAY`. On success insert the pair.

Every failure path builds an audit identity string from the claimed fields and produces a DENY audit record before returning the error. Claimed principals in DENY records are unverified by definition; verified identities accompany ALLOW records.

Authorization then checks the opcode's required scope bit against `cap.scopes`. For opcodes `0x10..0x17`, if the capability prefix is non-empty, the secret name must start with that prefix; otherwise `E_SCOPE`. `SHUTDOWN` additionally requires `kind=2` (admin).

## 6. Scope semantics

| Scope | Bit | Operations |
|---|---|---|
| READ | 0x0001 | `SECRET_GET` (active version) |
| INSPECT | 0x0002 | `SECRET_INSPECT` (metadata only) |
| LIST | 0x0004 | `SECRET_LIST` (metadata rows, prefix-filtered) |
| WRITE | 0x0008 | `SECRET_PUT` |
| DEPRECATE | 0x0010 | `SECRET_DEPRECATE` |
| ACTIVATE | 0x0020 | `SECRET_ACTIVATE` |
| REVOKE | 0x0040 | `SECRET_REVOKE` |
| DESTROY | 0x0080 | `SECRET_DESTROY` |
| DEPRECATED_OK | 0x0100 | allows explicit reads of deprecated versions |
| CAP_MANAGE | 0x0200 | `CAP_ISSUE`, `CAP_LIST`, `CAP_REVOKE`, `CAP_ROTATE`, `CAP_INSPECT` |
| AUDIT_READ | 0x0400 | `AUDIT_VERIFY`, `AUDIT_TAIL`, `AUDIT_HEAD` |

A developer capability with `SCOPE_READ` but without `SCOPE_DEPRECATED_OK` receives `E_DEPRECATED_FORBIDDEN` when explicitly requesting a deprecated version. The admin capability has `SCOPE_ALL`.

## 7. Capability lifecycle

- **Issue**: admin-authenticated `CAP_ISSUE` allocates a free slot (up to 128), validates `dev_id`, `scopes` (non-zero subset of `0x07FF`), optional `expires` (0 or future), optional prefix, generates id and 32-byte secret, wraps secret under `K_wrap`, stores fingerprint, stages store, audits, and returns `CAP_ID` + `CAP_SECRET` once. The secret is zeroized from handler stack and response buffers after use.
- **Rotate**: `CAP_ROTATE` on an active, non-expired developer capability creates a new capability with the same dev/scopes/prefix/expiry, marks the old one revoked and zeroizes its wrapped key; the new secret is returned once. Old id immediately fails with `E_CAP_REVOKED`.
- **Revoke**: `CAP_REVOKE` marks a developer capability revoked and zeroizes its wrapped key; subsequent requests with it fail before unwrap with `E_CAP_REVOKED`. Admin capability revocation through the API is refused (`E_INVALID_ARG`) to prevent lockout.
- **Expiry**: enforced at authentication time; expired capability requests are denied with `E_EXPIRED` and audited.
- **Inspect/list**: metadata only; never returns raw secret, wrapped key, or fingerprint-derived secret.

## 8. Zeroization and custody

- Passphrase, `K_pw`, `K_master`, `pepper` copies are wiped immediately after key derivation at init/startup and on fail-stop/shutdown.
- Unwrapped capability secrets, DEKs, AAD buffers, HMAC contexts, and computed MAC buffers live only on stack frames that are explicitly wiped before return.
- Plaintext secrets are returned to callers over the local socket and wiped from core scratch buffers after being copied to the per-connection write buffer; write buffers are wiped after transmission; consumed request frames are wiped from connection read buffers.
- Operators must treat the printed admin key as a secret, pass the passphrase through a terminal or protected fd, and protect `store.nezha` (mode 0600 by core) and its backups.

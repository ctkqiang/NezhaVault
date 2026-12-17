# NezhaVault Binary Wire Protocol (NZV1)

All multi-byte integers are big-endian unless stated otherwise. The transport is a byte stream on an `AF_UNIX`, `SOCK_STREAM` socket (default path `nezha.sock`, mode `0600`). There is no JSON, no text framing, and no SDK. A client is any program that can open a Unix socket and write the structures below.

The implementation supports one frame at a time or multiple pipelined frames on a connection. Responses are returned strictly in request order. After a framing error (`E_PROTO`, `E_FRAME_TOO_LARGE`) the server sends the error response and closes the connection.

## 1. Request frame

```text
offset  size  field
0       4     magic = 0x4E5A5631 ("NZV1")
4       1     proto = 1
5       1     opcode
6       2     flags
8       4     body_len          length of TLV body
12      4     auth_len          length of auth block (0 if unauthenticated)
16      8     request_id        echoed in response; also recorded in audit
24      8     timestamp         client Unix seconds (authenticated ops)
32      16    nonce             unique per authenticated request
48      auth_len   auth block
...     body_len   TLV body
```

Total frame length is `48 + auth_len + body_len` and MUST be `<= 8192`. `auth_len <= 160`, `body_len <= 8144`.

### Flags

| Bit | Name | Used by | Meaning |
|---|---|---|---|
| 0 | `FLAG_EXPLICIT_VERSION` | `SECRET_GET` | Explicit version selection; must be paired with a `VERSION` TLV |
| 1 | `FLAG_CAS` | `SECRET_PUT` | Compare-and-swap; requires `VERSION` TLV = expected current version count (0 if secret absent) |
| 2 | `FLAG_DESTROY_ALL` | `SECRET_DESTROY` | Reserved marker for destroy-all (omitting `VERSION` already destroys all versions) |

For `SECRET_PUT` and `SECRET_GET`, any other flag bit is rejected with `E_INVALID_ARG`. `SECRET_GET` requires the explicit flag if and only if `VERSION` is present. Other opcodes reserve flags as zero.

## 2. Auth block

Unauthenticated `HELLO` has `auth_len = 0`.

```text
offset  size  field
0       1     auth_type     1 = admin capability, 2 = developer capability
1       1     scheme        1 = HMAC-SM3-256
2       2     principal_len length of principal UTF-8 bytes (<= 64)
4       2     key_id_len    length of capability id (must be 16)
6       2     reserved      must be 0
8       32    mac           HMAC-SM3 tag
40      principal_len   principal bytes
...     key_id_len      key_id bytes (16 ASCII lowercase hex characters)
```

`auth_len` MUST equal `40 + principal_len + key_id_len`.

- Admin: `auth_type = 1`, `principal = "admin"`, `key_id` = admin capability id, HMAC key = raw 32-byte admin capability secret.
- Developer: `auth_type = 2`, `principal` = dev id bound to the capability, `key_id` = capability id, HMAC key = raw 32-byte capability secret.

The MAC is computed over the canonical transcript:

```text
HMAC-SM3(key,
    request_header[0..47]
 || auth_block[0..7]          // type, scheme, principal_len, key_id_len, reserved
 || principal_bytes
 || key_id_bytes
 || body_bytes)
```

The `mac` field itself is not part of the transcript. The server verifies the MAC in constant time, checks the capability kind/state/expiry, checks `|now - timestamp| <= 300`, and rejects a repeated `(key_id, nonce)` pair from the process replay cache with `E_REPLAY`.

## 3. Response frame

```text
offset  size  field
0       4     magic = 0x4E5A5231 ("NZR1")
4       1     proto = 1
5       1     status (see status table)
6       2     flags (bit 0 = audited; always set to 1 by this implementation)
8       4     body_len
12      4     reserved = 0
16      8     request_id (echoed)
24      8     audit_seq (sequence number of the durable audit record)
32      body_len  TLV body
```

Every request, allowed or denied, is audited before the response is written. `audit_seq` therefore always identifies the audit record for this response in this implementation. For denied requests, `status` is non-zero and the body contains `TAG_REASON` (u16 status code) as a TLV. Allowed requests return the opcode-specific TLVs below.

## 4. TLV encoding

```text
u16 tag | u16 length | value[length]
```

No padding. Tag values are 16-bit; length is 16-bit and counts value bytes only. Unknown request tags are skipped for forward compatibility. Duplicate known tags are rejected with `E_INVALID_ARG`.

| Tag | Name | Value encoding |
|---|---|---|
| 0x0001 | `NAME` | UTF-8 secret name, 1..64 bytes `[a-z0-9_-]` |
| 0x0002 | `VALUE` | raw secret bytes, 1..4096 bytes |
| 0x0003 | `VERSION` | u32 |
| 0x0004 | `STATE` | u8: 1 active, 2 deprecated, 3 revoked, 4 destroyed |
| 0x0005 | `LAST4` | 4 bytes (last 4 bytes of value, or ASCII `****` when value length < 4) |
| 0x0006 | `DIGEST` | 32 bytes = `SM3(hex(name) : hex(value))` |
| 0x0007 | `TIMESTAMP` | u64 Unix seconds |
| 0x0008 | `DEV_ID` | 1..31 bytes `[a-z0-9_-]` |
| 0x0009 | `SCOPES` | u32 scope bitmask |
| 0x000A | `EXPIRES` | u64 Unix seconds; 0 = never |
| 0x000B | `CAP_SECRET` | 32 raw bytes; returned once at issue/rotate |
| 0x000C | `CAP_ID` | 16 ASCII lowercase hex characters |
| 0x000D | `MSG` | UTF-8 diagnostic (defined; not emitted by current core) |
| 0x000E | `COUNT` | u32 |
| 0x000F | `RECORD` | nested TLV sequence |
| 0x0010 | `AUDIT_SEQ` | u64 |
| 0x0011 | `AUDIT_HASH` | 32-byte chain entry hash |
| 0x0012 | `NAME_PREFIX` | 0..64 bytes `[a-z0-9_-]` (raw bytes, not hex) |
| 0x0013 | `PROTO_VER` | u8 |
| 0x0014 | `VAULT_ID` | UTF-8 |
| 0x0015 | `SUITE` | UTF-8 crypto suite string |
| 0x0016 | `MAX_FRAME` | u32 |
| 0x0017 | `MAX_VALUE` | u32 |
| 0x0018 | `ITERATIONS` | u32 PBKDF2 iteration count |
| 0x0019 | `CAP_KIND` | u8: 1 developer, 2 admin |
| 0x001A | `CREATED` | u64 |
| 0x001B | `CHANGED` | u64 |
| 0x001C | `ACTIVE_VERSION` | u32 (0 = none) |
| 0x001D | `OPCODE` | u8 (audit tail) |
| 0x001E | `DECISION` | u8: 0 allowed, 1 denied (audit tail) |
| 0x001F | `REASON` | u16 status/reason code |
| 0x0020 | `WHO` | audit principal bytes |
| 0x0021 | `FP` | 32-byte capability fingerprint |
| 0x0022 | `CAP_STATE` | u8: 1 active, 2 revoked |

## 5. Scope bitmask

| Bit | Name | Grants |
|---|---|---|
| 0x0001 | `SCOPE_READ` | `SECRET_GET` |
| 0x0002 | `SCOPE_INSPECT` | `SECRET_INSPECT` |
| 0x0004 | `SCOPE_LIST` | `SECRET_LIST` |
| 0x0008 | `SCOPE_WRITE` | `SECRET_PUT` |
| 0x0010 | `SCOPE_DEPRECATE` | `SECRET_DEPRECATE` |
| 0x0020 | `SCOPE_ACTIVATE` | `SECRET_ACTIVATE` |
| 0x0040 | `SCOPE_REVOKE` | `SECRET_REVOKE` |
| 0x0080 | `SCOPE_DESTROY` | `SECRET_DESTROY` |
| 0x0100 | `SCOPE_DEPRECATED_OK` | Allows explicit reads of deprecated versions |
| 0x0200 | `SCOPE_CAP_MANAGE` | `CAP_ISSUE`, `CAP_LIST`, `CAP_REVOKE`, `CAP_ROTATE`, `CAP_INSPECT` |
| 0x0400 | `SCOPE_AUDIT_READ` | `AUDIT_VERIFY`, `AUDIT_TAIL`, `AUDIT_HEAD` |
| 0x07FF | `SCOPE_ALL` | All defined scopes (held by admin capability) |

A developer capability also carries a name prefix. If the prefix is non-empty, secret-targeting operations (`0x10..0x17`) are permitted only when the secret name begins with the prefix bytes; `LIST` silently filters to matching names.

## 6. Status codes

| Code | Name | Meaning |
|---|---|---|
| 0 | `E_OK` | Success |
| 1 | `E_PROTO` | Malformed frame, bad magic/version/auth envelope |
| 2 | `E_AUTH` | Missing/invalid MAC, unknown capability, bad principal/kind |
| 3 | `E_SCOPE` | Authenticated but scope or prefix does not permit the action |
| 4 | `E_NOT_FOUND` | Secret, version, or capability not found |
| 5 | `E_VERSION_CONFLICT` | CAS expected version mismatch |
| 6 | `E_EXPLICIT_REQUIRED` | Secret has no active version; explicit version required |
| 7 | `E_DEPRECATED_FORBIDDEN` | Explicit deprecated read without `SCOPE_DEPRECATED_OK` |
| 8 | `E_REVOKED` | Target version is revoked |
| 9 | `E_DESTROYED` | Target version is destroyed |
| 10 | `E_INVALID_ARG` | Invalid/missing TLV, flag, or field value |
| 11 | `E_AUDIT_FAIL` | Audit append/fsync failure (core fails closed/stops) |
| 12 | `E_INTERNAL` | Internal crypto/store failure |
| 13 | `E_REPLAY` | Nonce replay detected |
| 14 | `E_EXPIRED` | Timestamp outside window or capability expired |
| 15 | `E_FRAME_TOO_LARGE` | Frame exceeds maximum |
| 16 | `E_UNSUPPORTED` | Unknown opcode |
| 17 | `E_STORE_FAIL` | Store staging/commit failure (core fails closed/stops) |
| 18 | `E_CAP_REVOKED` | Capability has been revoked |
| 19 | `E_LIMIT` | Capacity or response-size limit reached |
| 20 | `E_STATE` | Invalid version state transition |

## 7. Opcodes

### 0x01 HELLO

Auth: none (`auth_len = 0`). Body: none.
Response TLVs: `PROTO_VER` u8=1, `VAULT_ID`, `SUITE` = `SM3/AES-256-GCM/HMAC-SM3/PBKDF2-SM3`, `MAX_FRAME` u32=8192, `MAX_VALUE` u32=4096, `ITERATIONS` u32.

### 0x10 SECRET_PUT

Auth: `SCOPE_WRITE` + prefix. Flags: optional `FLAG_CAS`.
Request: `NAME`, `VALUE`, optional `VERSION` (expected latest total version number when `FLAG_CAS` is set; 0 means "must not exist").
Response: `NAME`, `VERSION` (new version), `STATE`=1, `CREATED`, `CHANGED`, `LAST4`, `DIGEST`.
A new put on an existing secret deprecates the previous active version atomically.

### 0x11 SECRET_GET

Auth: `SCOPE_READ` + prefix. Flags: optional `FLAG_EXPLICIT_VERSION`.
Request: `NAME`, optional `VERSION` (iff `FLAG_EXPLICIT_VERSION`).
Default (no version): returns the active version; if none exists, returns `E_EXPLICIT_REQUIRED`.
Explicit version: active -> allowed; deprecated -> allowed only with `SCOPE_DEPRECATED_OK` (admin has it); revoked -> `E_REVOKED`; destroyed -> `E_DESTROYED`.
Response: `NAME`, `VERSION`, `STATE`, `VALUE` (plaintext), `DIGEST`, `LAST4`, `CREATED`, `CHANGED`.

### 0x12 SECRET_INSPECT

Auth: `SCOPE_INSPECT` + prefix. Flags: 0.
Request: `NAME`.
Response: `NAME`, `ACTIVE_VERSION` u32 (0 if none), `COUNT` u32, then `COUNT` `RECORD` TLVs. Each record contains `VERSION`, `STATE`, `CREATED`, `CHANGED`, `LAST4`, `DIGEST`. `VALUE` is never present.

### 0x13 SECRET_LIST

Auth: `SCOPE_LIST` + prefix. Flags: 0.
Request: optional `NAME_PREFIX` filter.
Response: `COUNT` u32, then `COUNT` `RECORD` TLVs; each contains `NAME`, `ACTIVE_VERSION`, `COUNT` (number of versions), `STATE` and `CHANGED` of the latest version number, and no value. Results are filtered by both the capability prefix and the request prefix.

### 0x14 SECRET_DEPRECATE

Auth: `SCOPE_DEPRECATE` + prefix. Flags: 0.
Request: `NAME`, `VERSION`. Version must be active.
Response: `NAME`, `VERSION`, `STATE`=2, `CHANGED`.

### 0x15 SECRET_ACTIVATE

Auth: `SCOPE_ACTIVATE` + prefix. Flags: 0.
Request: `NAME`, `VERSION`.
Active -> idempotent `E_OK`; deprecated -> becomes active and any other active version becomes deprecated; revoked/destroyed -> `E_REVOKED`/`E_DESTROYED`.
Response: `NAME`, `VERSION`, `STATE`=1, `CHANGED`.

### 0x16 SECRET_REVOKE

Auth: `SCOPE_REVOKE` + prefix. Flags: 0.
Request: `NAME`, `VERSION`. State must be active or deprecated. Crypto-shreds the version ciphertext/wrapped key/nonce/tag and sets `ct_len=0`.
Response: `NAME`, `VERSION`, `STATE`=3, `CHANGED`.

### 0x17 SECRET_DESTROY

Auth: `SCOPE_DESTROY` + prefix. Flags: 0 or `FLAG_DESTROY_ALL`.
Request: `NAME`, optional `VERSION`. With `VERSION`: destroys that non-destroyed version. Without `VERSION`: destroys all non-destroyed versions; returns `E_STATE` if none were destroyable. Zeroizes ciphertext/wrapped key/nonce/tag/last4 and sets `ct_len=0`.
Response: `NAME`, `VERSION` (requested version, or 0 for destroy-all), `STATE`=4, `COUNT` (versions destroyed).

### 0x20 CAP_ISSUE

Auth: `SCOPE_CAP_MANAGE`. Flags: 0.
Request: `DEV_ID`, `SCOPES` (non-zero subset of `SCOPE_ALL`), optional `EXPIRES` (0 or future Unix seconds), optional `NAME_PREFIX`.
Response: `CAP_ID` (16 ASCII hex), `CAP_SECRET` (32 raw bytes, returned once), `DEV_ID`, `SCOPES`, `EXPIRES`, `CREATED`, `CAP_KIND`=1, `NAME_PREFIX`, `FP`.
Only admin-kind capabilities can typically hold `SCOPE_CAP_MANAGE`, but issuing follows the same scope check.

### 0x21 CAP_LIST

Auth: `SCOPE_CAP_MANAGE`. Flags: 0.
Request: optional `DEV_ID` filter.
Response: `COUNT` u32, then `COUNT` `RECORD` TLVs with `CAP_ID`, `DEV_ID`, `CAP_KIND`, `SCOPES`, `EXPIRES`, `CREATED`, `CAP_STATE`, `NAME_PREFIX`, `FP`. Secrets and wrapped keys are never included.

### 0x22 CAP_REVOKE

Auth: `SCOPE_CAP_MANAGE`. Flags: 0.
Request: `CAP_ID`. Refuses admin-kind capabilities with `E_INVALID_ARG`; already-revoked returns `E_STATE`. Zeroizes the wrapped capability key.
Response: `CAP_ID`, `CAP_STATE`=2.

### 0x23 CAP_ROTATE

Auth: `SCOPE_CAP_MANAGE`. Flags: 0.
Request: `CAP_ID` of an active developer capability (admin cap refused with `E_INVALID_ARG`; expired old cap returns `E_EXPIRED`). Issues a new capability with the same dev id, scopes, prefix and expiry, and revokes/zeroizes the old capability.
Response: same fields as `CAP_ISSUE` for the new capability.

### 0x24 CAP_INSPECT

Auth: `SCOPE_CAP_MANAGE`. Flags: 0.
Request: `CAP_ID`.
Response: metadata TLVs equal to one CAP_LIST record (`CAP_ID`, `DEV_ID`, `CAP_KIND`, `SCOPES`, `EXPIRES`, `CREATED`, `CAP_STATE`, `NAME_PREFIX`, `FP`); no secret or wrapped key.

### 0x30 AUDIT_VERIFY

Auth: `SCOPE_AUDIT_READ`. Flags: 0. Body: none.
Re-reads the audit file from disk, verifies sequence continuity, previous-hash linkage, entry hashes and MACs under `K_audit`.
Response: `COUNT` u32 (records verified), `AUDIT_SEQ` u64 (head sequence), `AUDIT_HASH` 32 (head entry hash). The response reflects the head before this request's own audit record is appended; the response header's `audit_seq` is this request's record.

### 0x31 AUDIT_TAIL

Auth: `SCOPE_AUDIT_READ`. Flags: 0.
Request: optional `AUDIT_SEQ` (first sequence to return, default 1), optional `COUNT` (1..32, default 16; 0 invalid; values above 32 clamped to 32).
Response: `COUNT` u32 (records returned), then `COUNT` `RECORD` TLVs, each containing `AUDIT_SEQ` u64, `TIMESTAMP` u64, `OPCODE` u8, `DECISION` u8, `REASON` u16, `VERSION` u32, `NAME`, `WHO`. Audit records never contain secret values.

### 0x32 AUDIT_HEAD

Auth: `SCOPE_AUDIT_READ`. Flags: 0. Body: none.
Response: `AUDIT_SEQ` u64, `AUDIT_HASH` 32.

### 0x7F SHUTDOWN

Auth: admin-kind capability. Flags: 0. Body: none.
Response: empty success body. The response is written, then the server closes the connection, listener, audit log and unlinks the socket before exiting 0.

## 8. Minimal raw client sequence

1. Connect to the Unix socket.
2. Build request header with a unique nonce and current timestamp.
3. For authenticated calls, build the auth prefix + zero MAC placeholder + principal + key_id; compute `HMAC-SM3(raw_key, header || prefix || principal || key_id || body)`; place MAC at auth offset 8.
4. Send `header || auth_block || body`.
5. Read the 32-byte response header, then `body_len` bytes; decode TLVs.
6. Verify `magic == NZR1`, `request_id` echo, and `status == 0` before using body fields.

Key representation note: `admin_cap_key` printed by `init` is lowercase hex of the 32-byte key and must be hex-decoded before HMAC. `CAP_SECRET` returned by `CAP_ISSUE` / `CAP_ROTATE` is already 32 raw bytes.

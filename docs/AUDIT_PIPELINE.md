# Immutable Pre-Reply Audit Logging Pipeline

Every request handled by the core — allowed or denied — produces exactly one audit record before any response bytes are sent. The log is a binary, append-only, hash-chained file at `<store>.audit` (for the default store `store.nezha`, the audit path is `store.nezha.audit`).

## 1. What is recorded

| Required element | Field | Encoding |
|---|---|---|
| who | `who` payload | ASCII/UTF-8: `anon`, `admin:<principal>`, or `dev:<dev_id>:<cap_id>` |
| what | `opcode` + `name` payload | opcode u8; target secret name, capability id, dev id, or empty depending on operation |
| version | `secret_version` u32 | resolved/target version for secret ops; new version on PUT; 0 when N/A |
| when | `timestamp` u64 | server Wall-clock Unix seconds (`gettimeofday`) at audit creation |
| status | `decision` u8 + `reason` u8 | decision 0 ALLOW / 1 DENY; reason 0 on allow, otherwise status code (e.g., `E_AUTH`=2, `E_SCOPE`=3) |
| correlation | `request_id` u64 | echoed request id from the wire header |
| ordering | `seq` u64 | strictly increasing starting at 1; also returned to caller as response header `audit_seq` |
| integrity | `prev_hash`, `entry_hash`, `mac` | 32 bytes each; chain linkage and HMAC-SM3 authentication |

On failed authentication the server has not proven the claimed identity; audit still records the claimed `who` string (for example `dev:<claimed>:<claimed_id>`) with decision DENY and reason `E_AUTH`. ALLOW records always come from a verified capability.

## 2. Record layout

All integers are big-endian. There is no padding between fields.

```text
offset  size  field
0       4     magic = "NZAL" (0x4E5A414C)
4       1     version = 1
5       1     opcode
6       1     decision        0 = ALLOW, 1 = DENY
7       1     reason          status code if denied, else 0
8       8     seq             u64, starts at 1
16      8     timestamp       u64 Unix seconds (server time)
24      8     request_id      u64
32      4     secret_version  u32 (0 if not applicable)
36      2     name_len        u16 (0..64)
38      2     who_len         u16 (0..120)
40      32    prev_hash       entry_hash of previous record; 32 zero bytes for seq 1
72      32    entry_hash      SM3 over the canonical fields below
104     32    mac             HMAC-SM3(K_audit, entry_hash)
136     name_len   name bytes
136+name_len who_len  who bytes
```

Total record size = `136 + name_len + who_len`.

### Canonical hashing

```text
entry_hash = SM3( record[0..71] || name_bytes || who_bytes )
```

`record[0..71]` covers magic, version, opcode, decision, reason, seq, timestamp, request_id, secret_version, name_len, who_len, and `prev_hash`. `entry_hash` and `mac` are not hashed.

```text
mac = HMAC-SM3(K_audit, entry_hash)
```

The genesis `prev_hash` is 32 zero bytes. A valid chain therefore requires:

- `seq` increases by exactly 1 per record starting at 1;
- `record[i].prev_hash == record[i-1].entry_hash` (zero for the first record);
- `entry_hash` recomputes over the canonical fields;
- `mac` verifies under `K_audit` (master-derived subkey, see KEYS_AND_CAPABILITIES.md).

Tampering with any field, deleting a record, reordering records, truncating the tail, or forging a record without `K_audit` is detected by the chain verifier.

## 3. Durable pre-reply pipeline

The request orchestrator follows a fixed stage order. The key property is: **no response frame is written to a client socket until its audit record has been appended with a single write and `fsync`ed**.

### Allowed request

1. Parse/authenticate/authorize the request (failures branch to the denied pipeline).
2. Handler validates input and computes the response body and final audit target (name/version).
3. If the operation mutates state:
   - snapshot the secret and capability arenas (`state_backup`);
   - apply the transition in memory;
   - serialize the complete next store image to `<store>.tmp`, HMAC-seal it, and `fsync` the temp file. Failure restores the snapshot and returns `E_STORE_FAIL` (staged flag remains clear).
   - mark the mutation staged.
4. Check TLV response overflow; if present, convert to `E_LIMIT`, restore snapshot, unlink temp file, and fall to the denied pipeline.
5. Set decision=ALLOW, reason=0. Build the audit record from the global audit context (opcode, verified who, target name, resolved/new version, server timestamp, request id).
6. Append the record to the audit fd (opened `O_RDWR|O_CREAT|O_APPEND`, mode 0600) and `fsync` the audit fd.
   - On write or `fsync` failure: restore any staged snapshot, unlink the temp file, zeroize key material, and exit 11 (fail-stop). No reply is sent and the server stops rather than emitting an unlogged response.
7. Update the in-memory audit head (`seq`, `entry_hash`).
8. Commit staged mutation: `rename(<store>.tmp, store.nezha)`. On failure: zeroize keys and exit 17 (fail-stop, no reply).
9. Build the 32-byte response header with `audit_seq` and the response body into the connection write buffer; zeroize the response body builder.
10. Reactor writes the response; after completion it zeroizes the write buffer and resets the connection for the next frame.

### Denied request

1. A denial can occur at any validation stage (protocol errors, parse errors, auth failures, scope/prefix denial, handler validation, invalid state, missing resource, conflict, limit).
2. If a mutation was staged earlier, restore the arena snapshot and unlink the temp file.
3. Replace the response body with `TAG_REASON` (u16 status code).
4. Set decision=DENY, reason=status.
5. Append and `fsync` the audit record (same fail-stop on failure: exit 11, no reply).
6. Build and send the error response with `status != 0` and its `audit_seq`.

### Correlating replies and records

Every response header contains the `audit_seq` of the record written for that request. Immediately after receiving a reply, a client or monitor can read the audit log at that sequence and see who/what/version/when/status. Integration tests assert this by parsing the log immediately after each response.

## 4. Startup verification

Before the listening socket is created, `serve` opens/creates the audit file and verifies the existing chain from byte 0 to EOF:

- minimum header size and record length bounds;
- magic and version;
- decision in {0,1};
- sequence continuity from 1;
- `prev_hash` linkage including genesis zeros;
- recomputation of `entry_hash`;
- `HMAC-SM3(K_audit, entry_hash)` verification in constant time.

Any malformed, truncated, or forged record causes startup to fail with exit code 5. The recovered head sequence/hash become the in-memory head for new appends. No new append happens without first verifying the chain.

## 5. Audit read protocol

- `AUDIT_HEAD` returns the current durable `AUDIT_SEQ` and 32-byte `AUDIT_HASH`.
- `AUDIT_VERIFY` maps the audit file, re-verifies the full chain from disk, and returns record `COUNT`, head `AUDIT_SEQ`, and head `AUDIT_HASH` (state before this verify request's own record is appended; the response header `audit_seq` identifies that new record).
- `AUDIT_TAIL` returns up to 32 records starting at a requested sequence; each record TLV carries sequence, timestamp, opcode, decision, reason, version, name, and who. It never exposes wrapped keys or secret values.
- Audit read requires `SCOPE_AUDIT_READ`; denied audit reads are themselves audited.

## 6. Immutability properties and operational guidance

- The core never rewrites, truncates, or deletes audit records. It only opens the file in append mode and writes complete records; `fsync` is issued per record before reply.
- Hash chaining + HMAC-SM3 under `K_audit` (derived from the passphrase-protected key hierarchy) makes offline tampering evident.
- File permission is 0600 when created. For stronger WORM guarantees, ship the audit file to an external append-only sink or filesystem snapshot; the core's guarantee is integrity detection plus fail-closed writes.
- An audit write failure or commit failure after audit turns into a fail-stop exit so the vault cannot keep serving without durable logging.
- Audit records contain metadata, never plaintext secrets. Request read buffers containing submitted plaintext are zeroized after processing; response write buffers are zeroized after transmission.

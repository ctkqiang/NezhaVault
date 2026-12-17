# `store.nezha` Text Store Format

NezhaVault persists state in a line-oriented text file named `store.nezha` (extension `.nezha`). The format is intentionally not JSON: every record is a `key=value` line, fields are bounded and deterministic, and the file ends with an HMAC-SM3 seal. The sibling audit log is `store.nezha.audit`.

Properties:

- ASCII/UTF-8 text, LF-terminated lines, no blank lines, no comments, one `key=value` pair per line.
- All binary values are lower-case hexadecimal.
- File mode 0600; updates are staged to `store.nezha.tmp` and atomically renamed.
- Names, dev ids, prefixes use the identifier alphabet `[a-z0-9_-]`; secret names may not contain `.` because `.` is the record key delimiter. Values are raw bytes encoded as hex and may contain arbitrary bytes.

## 1. Header lines

Emitted in this order:

```text
format=nezha-store/1
vault=<vault_id>
kdf=pbkdf2-hmac-sm3
iter=<decimal iterations>
salt=<64 hex = 32-byte salt>
verifier=<64 hex = 32-byte verifier>
master_fp=<64 hex = 32-byte master fingerprint>
pepper_nonce=<24 hex = 12-byte nonce>
pepper_ct=<64 hex = 32-byte encrypted pepper>
pepper_tag=<32 hex = 16-byte AES-GCM tag>
```

Header constraints:

- `format` must equal `nezha-store/1`.
- `vault` must be a valid identifier of 1..63 bytes.
- `kdf` must equal `pbkdf2-hmac-sm3`.
- `iter` decimal in 1..5,000,000.
- Salt/verifier/master fingerprint/pepper fields decode to exact sizes above.

## 2. Secret records

For each stored secret and each version 1..`version_count`:

```text
secret.<name>.v<version>.state=<active|deprecated|revoked|destroyed>
secret.<name>.v<version>.created=<decimal unix seconds>
secret.<name>.v<version>.changed=<decimal unix seconds>
secret.<name>.v<version>.last4=<8 hex = 4 bytes>
secret.<name>.v<version>.sm3=<64 hex = 32-byte digest>
secret.<name>.v<version>.value=<hex envelope, or empty>
secret.<name>.v<version>.wrapped=<hex envelope, or empty>
```

Field meanings:

- `state`: version state; see STATE_MACHINE.md.
- `created` / `changed`: version creation timestamp and last state-change timestamp.
- `last4`: last four plaintext bytes when the value length is >= 4; otherwise hex of ASCII `****` (`2a2a2a2a`). Cleared (all zero bytes) on destroy.
- `sm3`: the key/value digest defined in Section 5. Retained across state transitions as metadata.
- `value`: when state is `active` or `deprecated` and `ct_len > 0`, hex of:
  ```text
  value_nonce(12) || ciphertext(ct_len) || gcm_tag(16)
  ```
  Empty once the version is revoked or destroyed (`ct_len = 0`).
- `wrapped`: when state is `active` or `deprecated` and `ct_len > 0`, hex of:
  ```text
  wrap_nonce(12) || wrapped_dek(32) || wrap_tag(16)
  ```
  Empty once revoked or destroyed.

Encryption and AAD construction is specified in KEYS_AND_CAPABILITIES.md. In short: the version DEK is random 32 bytes wrapped under `K_wrap` with an AAD binding label, name, version and created timestamp; the value is encrypted under the DEK with a separate nonce and a distinct AAD label binding the same metadata.

## 3. Capability records

For each stored capability (including the admin capability):

```text
cap.<cap_id>.dev=<dev_id>
cap.<cap_id>.kind=<dev|admin>
cap.<cap_id>.state=<active|revoked>
cap.<cap_id>.scopes=<8 hex = big-endian u32>
cap.<cap_id>.prefix=<hex of prefix bytes, or empty>
cap.<cap_id>.created=<decimal unix seconds>
cap.<cap_id>.expires=<decimal unix seconds, 0 = never>
cap.<cap_id>.fp=<64 hex = 32-byte fingerprint>
cap.<cap_id>.wrapped=<120 hex = 60-byte wrapped secret, or empty if revoked>
```

- `cap_id` is 16 lowercase hex ASCII characters.
- `scopes` is a 4-byte big-endian u32 rendered as 8 lowercase hex digits (for example `000007ff`), decoded by hex-decoding to 4 bytes and reading big-endian.
- `prefix` is the raw prefix bytes hex-encoded; empty means no prefix restriction.
- `wrapped` is `nonce(12) || ct(32) || tag(16)` under `K_wrap`, or empty after revocation/rotation when the wrapped secret was zeroized.
- `fp` is `SM3("nezha-cap-fp-v1" || cap_secret)`.

## 4. SM3 key/value digest

The digest recorded in `secret.<name>.v<N>.sm3` is:

```text
digest = SM3( hex_lowercase(name_bytes) || ":" || hex_lowercase(value_bytes) )
```

Both the key (secret name bytes) and the raw value bytes are hex-encoded in lower case, joined with a single ASCII colon (`0x3A`), then hashed with SM3 (32-byte output). Example:

```text
name  = "api_key"              hex = 6170695f6b6579
value = "s3cr3t-value-1234"    hex = 7333637233742d76616c75652d31323334
digest = SM3(6170695f6b6579:7333637233742d76616c75652d31323334)
       = 31fb1d128d305e8081c154fdd068dd36e3d91fb6f32148bb665cc4044db31258
```

The same digest is returned by `SECRET_PUT`, `SECRET_GET`, and nested records from `SECRET_INSPECT` (tag `DIGEST`, 32 bytes). It lets callers compare a candidate value to metadata without storing plaintext.

## 5. Integrity seal

The final line of the file is always:

```text
meta.mac=<64 hex = 32-byte HMAC-SM3 tag>
```

Definition:

```text
meta.mac = HMAC-SM3(K_meta, bytes_from_file_start_up_to_but_not_including_the_final_meta.mac_line)
```

The canonical region is every byte before the `meta.mac=` line, including its preceding newline terminator of the previous line. The seal line itself is fixed at 74 bytes (`9` bytes for `meta.mac=`, `64` hex chars, `1` LF) and must be the last bytes of the file. The loader requires `file_size - meta_line_offset == 74`; trailing bytes or a missing seal are rejected. `K_meta = HMAC-SM3(K_master, "nezha-meta-v1")` and requires the passphrase to derive.

Loading order:

1. Validate syntax and parse header fields.
2. Unlock passphrase -> `K_pw` -> verifier -> decrypt pepper -> `K_master` -> subkeys.
3. Verify `meta.mac` over the canonical prefix.
4. Reconstruct derived fields (`version_count` = highest version, `active_version` = the version marked active) and serve.

Any failure aborts startup with exit code 4.

## 6. Loader field parsing

The parser scans lines split at the first `=`. The `format` line is validated exactly. Header keys are matched by exact key name and decoded with strict size checks. `secret.` lines are parsed as:

```text
secret.<name>.v<digits>.<field>
```

- `<name>` validated `[a-z0-9_-]`, 1..64 bytes.
- version digits 1..4 chars, parsed decimal, must be 1..8.
- `state` accepts the four state words; `created`/`changed` decimal u64; `last4` hex 4 bytes; `sm3` hex 32 bytes.
- `value`: empty sets `ct_len = 0`; otherwise hex chars must be even, decoded length in 29..4124, `ct_len = decoded_len - 28`. The decoder places the 12-byte nonce at the version nonce field, `ct_len` ciphertext bytes at the ciphertext field, and the trailing 16-byte tag at the fixed tag field (not contiguous for short values).
- `wrapped`: empty zeroes the 60-byte wrapped area; otherwise exactly 120 hex chars decoded into the contiguous nonce(12)/wrapped-dek(32)/tag(16) layout.

`cap.` lines are parsed as `cap.<16hex>.<field>` for `dev`, `kind`, `state`, `scopes`, `prefix`, `created`, `expires`, `fp`, `wrapped`. Unknown keys or malformed values fail loading. Duplicate version/field lines overwrite or are rejected only when structural bounds fail; generated stores never contain duplicates.

After loading, `version_count` is the maximum version seen and `active_version` is reconstructed from the version whose state is `active` (or 0 if none; generated stores always satisfy the single-active invariant). This is how a restarted server knows which version default reads return.

## 7. Atomic save protocol

1. Build temp path `<store>.tmp` (store path + `.tmp`).
2. Open temp with `O_WRONLY | O_CREAT | O_TRUNC`, mode 0600.
3. Emit header, every secret version, every capability, updating an incremental HMAC-SM3 context for each emitted line.
4. Finalize `meta.mac`, write the final line without including it in the MAC, `fsync` the temp fd, close it.
5. The request orchestrator appends and `fsync`s the audit record for the operation.
6. Atomically `rename(<store>.tmp, <store>)`. No partial store is ever visible.

Read-only requests do not write the store. Denied requests discard any staged temp file and restore the in-memory snapshot.

## 8. Example excerpt

```text
format=nezha-store/1
vault=default
kdf=pbkdf2-hmac-sm3
iter=1000
salt=889fb818c3d6c503fef7bed33a6f410fe61c17bee8978b616dc97ef7277aac21
verifier=128a0b9835a4015c342389cbe52f283812f0ade260d5548e7071ce94245485da
master_fp=7beec0e4c763a1515fce744b007fd5bd03d9432696c896a64bb4735d4f8686b6
pepper_nonce=55f52cf81800755b9c395b76
pepper_ct=fd9484d3a70f63e7584a2088a793e8c88df11404f1c2a8461399c40310864e92
pepper_tag=0879fef70e5f5d8a57c6ee18f5039ade
cap.54aa07830452a91a.dev=admin
cap.54aa07830452a91a.kind=admin
cap.54aa07830452a91a.state=active
cap.54aa07830452a91a.scopes=000007ff
cap.54aa07830452a91a.prefix=
cap.54aa07830452a91a.created=1797434021
cap.54aa07830452a91a.expires=0
cap.54aa07830452a91a.fp=af7cba4a9b16d28e170975a6a0772f968f1c213123f77185e21c95cf93660a89
cap.54aa07830452a91a.wrapped=<120 hex chars>
secret.api_key.v1.state=active
secret.api_key.v1.created=1797434100
secret.api_key.v1.changed=1797434100
secret.api_key.v1.last4=31323334
secret.api_key.v1.sm3=31fb1d128d305e8081c154fdd068dd36e3d91fb6f32148bb665cc4044db31258
secret.api_key.v1.value=<hex of nonce||ciphertext||tag>
secret.api_key.v1.wrapped=<hex of wrap_nonce||wrapped_dek||wrap_tag>
meta.mac=<64 hex chars>
```

The audit file `store.nezha.audit` is binary append-only; its layout and verification rules are in AUDIT_PIPELINE.md.

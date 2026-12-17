# Versioned Secret State Machine

Each secret name has an ordered, non-reusable list of versions. Version numbers start at 1 and increase monotonically on every accepted `SECRET_PUT`; they are never reused, even after revoked or destroyed versions. A secret record persists as a tombstone after destructive operations so that version numbering and audit history remain stable.

## 1. States

| Value | State | Meaning | Plaintext readable? |
|---|---|---|---|
| 1 | `ACTIVE` | Current version; served by default `SECRET_GET` | Yes, scope and state checks pass |
| 2 | `DEPRECATED` | Superseded by a newer version or explicitly deprecated | Only via explicit version request plus `SCOPE_DEPRECATED_OK` (or admin) |
| 3 | `REVOKED` | Compromised/withdrawn; wrapped DEK, nonce, ciphertext and tag zeroized (`ct_len=0`) | Never; returns `E_REVOKED` |
| 4 | `DESTROYED` | Tombstoned; crypto material and last4 zeroized (`ct_len=0`) | Never; returns `E_DESTROYED` |

Per secret:

- `version_count` = highest version number ever created (1..8 in this build).
- `active_version` = the unique version currently in `ACTIVE`, or 0 if none.

## 2. Invariants

1. At most one version per secret is `ACTIVE` at any time on a valid store.
2. `ACTIVE -> DEPRECATED`, `ACTIVE/DEPRECATED -> REVOKED`, and any non-destroyed state -> `DESTROYED` are the only allowed state changes; `REVOKED` and `DESTROYED` are terminal.
3. A version in `REVOKED` or `DESTROYED` never returns to a readable state.
4. Version numbers strictly increase; a new version is always `version_count + 1`.
5. `REVOKE` and `DESTROY` zeroize the version's wrapped DEK, ciphertext, nonce and tag before the audit record is finalized. `DESTROY` also zeroizes `last4`.
6. `digest` (`SM3(hex(name) : hex(value))`) is retained as metadata across state changes; `last4` is retained on revoke and cleared on destroy.
7. New `PUT` on a secret with an active version atomically moves that active version to `DEPRECATED` and inserts the new version as the sole `ACTIVE` version within the same staged store image.

## 3. Transition table

| Operation | Required state | Result | Side effects / response |
|---|---|---|---|
| `SECRET_PUT` (new name) | secret absent | new v1 `ACTIVE` | `active=1`, encrypted value + wrapped DEK, response version/state/digest/last4/timestamps |
| `SECRET_PUT` (existing) | any existing state | new vN+1 `ACTIVE`; prior active (if any) -> `DEPRECATED` | old active `changed=now`; new version `created=changed=now`; CAS may require expected `version_count` |
| `SECRET_DEPRECATE` | target `ACTIVE` | `DEPRECATED` | if target was active, `active_version=0`; response `STATE=2` |
| `SECRET_ACTIVATE` | target `DEPRECATED` | `ACTIVE` | any previous active -> `DEPRECATED`; `active_version=target` |
| `SECRET_ACTIVATE` | target `ACTIVE` | no change (`E_OK` idempotent) | returns existing `changed` |
| `SECRET_REVOKE` | target `ACTIVE` or `DEPRECATED` | `REVOKED` | zeroize crypto fields, `ct_len=0`; if target was active, `active_version=0`; `changed=now` |
| `SECRET_DESTROY` with `VERSION` | target any state except `DESTROYED` | `DESTROYED` | zeroize crypto fields + `last4`, `ct_len=0`; clear active pointer if needed; response count 1 |
| `SECRET_DESTROY` without `VERSION` | at least one version non-destroyed | all non-destroyed versions -> `DESTROYED` | response `VERSION=0`, `COUNT` = number destroyed; if none destroyable -> `E_STATE` |
| `SECRET_GET` default | `active_version != 0` | returns active version | deprecated-only secret returns `E_EXPLICIT_REQUIRED` |
| `SECRET_GET` explicit | target exists | active allowed; deprecated allowed with `SCOPE_DEPRECATED_OK` | revoked -> `E_REVOKED`; destroyed -> `E_DESTROYED`; missing version -> `E_NOT_FOUND` |
| `SECRET_INSPECT` | secret exists | metadata for every version | never includes value; shows states, timestamps, last4, digest |
| `SECRET_LIST` | any | metadata rows | shows latest version number/state, active version, counts; no values |

## 4. Error semantics

| Condition | Status |
|---|---|
| Secret name missing | `E_NOT_FOUND` |
| Version number 0, > `version_count`, or absent explicit target | `E_NOT_FOUND` |
| `PUT` when `version_count == MAX_VERSIONS` | `E_LIMIT` |
| `PUT` with `FLAG_CAS` and expected mismatch (or expected non-zero for absent secret) | `E_VERSION_CONFLICT` |
| `GET` explicit version deprecated without `SCOPE_DEPRECATED_OK` | `E_DEPRECATED_FORBIDDEN` |
| `GET` default with no active version | `E_EXPLICIT_REQUIRED` |
| Target version revoked | `E_REVOKED` |
| Target version destroyed | `E_DESTROYED` |
| `DEPRECATE` on deprecated/revoked/destroyed | `E_STATE` (or `E_REVOKED`/`E_DESTROYED` for those states) |
| `DEPRECATE` on revoked | `E_REVOKED` |
| `DEPRECATE` on destroyed | `E_DESTROYED` |
| `ACTIVATE` on revoked | `E_REVOKED` |
| `ACTIVATE` on destroyed | `E_DESTROYED` |
| `REVOKE` on revoked or destroyed | `E_STATE` |
| `DESTROY` a single already-destroyed version, or destroy-all with nothing to destroy | `E_STATE` |
| Missing/invalid name/version/flags | `E_INVALID_ARG` |
| Unauthorized scope/prefix | `E_SCOPE` |

State-changing requests that fail validation never modify state, never stage a store image, and still produce a DENY audit record before the error reply.

## 5. Worked sequence

```text
PUT api_key=v1           -> v1 ACTIVE, active=1
GET (no version)         -> v1 plaintext
PUT api_key=v2           -> v1 DEPRECATED, v2 ACTIVE, active=2
GET (no version)         -> v2 plaintext
GET v1 explicit          -> allowed iff SCOPE_DEPRECATED_OK; else E_DEPRECATED_FORBIDDEN
DEPRECATE v2             -> v2 DEPRECATED, active=0
GET (no version)         -> E_EXPLICIT_REQUIRED
GET v2 explicit          -> deprecated read rules apply
ACTIVATE v1              -> v1 ACTIVE, active=1 (v2 remains DEPRECATED)
PUT api_key=v3           -> v1 DEPRECATED, v2 DEPRECATED, v3 ACTIVE
REVOKE v1                -> v1 REVOKED, crypto fields zeroized
DESTROY v2               -> v2 DESTROYED, last4/crypto zeroized
DESTROY (no version)     -> v1 (REVOKED) and v3 (ACTIVE) become DESTROYED, COUNT=2
```

Note on destroy-all: it transitions every version whose state is not already `DESTROYED`, including `REVOKED` versions, so after destroy-all no non-destroyed version remains. A later `PUT` allocates `version_count + 1` and creates a fresh `ACTIVE` version while retaining the tombstoned history.

## 6. Persistence mapping

Each version is serialized as flat text lines under `secret.<name>.v<N>.*`:

- `state=active|deprecated|revoked|destroyed`
- `created=<unix>`, `changed=<unix>`
- `last4=<8 hex>`
- `sm3=<64 hex>` = `SM3(hex(name) : hex(value))` (stable digest metadata)
- `value=<hex>` of `nonce(12) || ciphertext || tag(16)` when active/deprecated; empty once revoked/destroyed
- `wrapped=<hex>` of `wrap_nonce(12) || wrapped_dek(32) || wrap_tag(16)` when active/deprecated; empty once revoked/destroyed

On load, the parser validates each line, reconstructs `version_count` from the highest seen version, and rebuilds `active_version` from the version whose state is `ACTIVE`. The store seal prevents unauthenticated state edits.

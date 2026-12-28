# Sealedit v1 Format Specification (Frozen)

Status: **FROZEN** for v1. Gate G1. Every later step uses this layout as the single normative reference. The fixed header prefix, field order, byte order and AAD formulas are frozen; `nonce_len` and `tag_len` are derived from `aead_id` (§5.1), making `content_nonce` the only variable-width field. Any change to a fixed field, width, byte order or AAD formula requires a v2 migration, never an in-place edit; adding a §5.1 `aead_id` row with its `nonce_len`/`tag_len` is additive.

## 1. Conventions

- `||` denotes byte concatenation in the exact order written.
- All multi-byte integers are big-endian (BE) unless stated otherwise.
- Offsets are 0-based from the start of the structure.
- `slot_count` is one byte wide.
- `u64 BE(8)` and `u32 BE(4)` denote fixed-width BE integers.
- Magic values are raw bytes. Hex bytes are written as space-separated two-digit values, for example `53 45 44`. A NUL byte is written as `00`.

## 2. Encrypted file

### 2.1 Header (`49 + nonce_len(aead_id)` bytes)

The `aead_id` byte selects the content AEAD and therefore `nonce_len` and `tag_len` (section 5.1). Bytes 0..49 are a fixed-width prefix; `content_nonce` immediately follows and is the only variable-width field.

| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 7 | `magic` | `53 45 44 49 54 31 00` (ASCII `SEDIT1` plus NUL) |
| 7 | 1 | `version` | `0x01` |
| 8 | 1 | `aead_id` | content AEAD id, see section 5.1 |
| 9 | 8 | `generation` | `u64 BE(8)`, monotonic per file |
| 17 | 16 | `parent_node_seed` | raw bytes |
| 33 | 16 | `leaf_node_seed` | raw bytes |
| 49 | `nonce_len` | `content_nonce` | raw bytes, `nonce_len(aead_id)` bytes |

Total: `7 + 1 + 1 + 8 + 16 + 16 + nonce_len = 49 + nonce_len(aead_id)`. For `aead_id = 0x01` (`nonce_len = 24`) the header is 73 bytes; for `aead_id = 0x02` (`nonce_len = 12`) it is 61 bytes. An unknown `aead_id` is a hard parse error (`UnsupportedAead`); its header length cannot be determined.

### 2.2 Content AAD (`49 + nonce_len(aead_id)` bytes)

~~~text
content_aad = magic || version || aead_id || generation
           || parent_node_seed || leaf_node_seed || content_nonce
~~~

`content_aad` is the header byte-for-byte, so its length is `49 + nonce_len(aead_id)` (73 bytes for `aead_id = 0x01`, 61 bytes for `aead_id = 0x02`). There is no separate length field; the AAD is exactly the header prefix that precedes `ciphertext`.

### 2.3 Body

~~~text
ciphertext || tag(tag_len(aead_id))
~~~

The tag is `tag_len(aead_id)` bytes: 16 bytes for `aead_id = 0x01` and `0x02`. No padding, no length prefix and no trailer beyond the tag.

## 3. Keystore

### 3.1 Keystore header (17 bytes)

| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 7 | `magic` | `53 45 41 4c 4b 45 59` (ASCII `SEALKEY`) |
| 7 | 1 | `version` | `0x01` |
| 8 | 1 | `slot_count` | number of slots |
| 9 | 8 | `revision` | `u64 BE(8)`, monotonic per keystore |

Total: `7 + 1 + 1 + 8 = 17`. The NUL notation in early drafts was a display terminator only; the stored magic is exactly 7 ASCII bytes.

### 3.2 Key slot (114 bytes)

Every slot starts with a fixed 12-byte slot header that is always decoded first.
`slot_type` identifies the slot scheme and determines the body layout and the
`slot_aad` composition. For `slot_type = 0x01` (the only registered v1 scheme):

| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 1 | `version` | slot header version, `0x01` |
| 1 | 8 | `revision` | `u64 BE(8)`, mirrors the keystore header |
| 9 | 1 | `slot_type` | slot scheme id, see section 5.2 |
| 10 | 1 | `slot_index` | `u8`, zero-based position in the keystore |
| 11 | 1 | `slot_count` | `u8`, mirrors the keystore header |
| 12 | 16 | `salt` | raw bytes |
| 28 | 4 | `m_cost` | `u32 BE(4)`, KiB |
| 32 | 4 | `t_cost` | `u32 BE(4)`, passes |
| 36 | 4 | `p_cost` | `u32 BE(4)`, lanes |
| 40 | 24 | `nonce` | raw bytes, 24-byte XChaCha20 nonce |
| 64 | 2 | `wrapped_len` | `u16 BE(2)`, MUST be 48 in v1 |
| 66 | 48 | `wrapped_root_key` | 32-byte key plus 16-byte tag |

Total: `12 + 16 + 4 + 4 + 4 + 24 + 2 + 48 = 114` (12-byte header + 102-byte body).

`slot_index` MUST be the slot's sequential position and `revision` and
`slot_count` MUST equal the keystore header fields; disagreement is a hard parse
error.

### 3.3 Slot AAD (64 bytes for `slot_type = 0x01`)

~~~text
slot_aad = slot_header || nonce || salt
        || m_cost || t_cost || p_cost
~~~

| Component | Size | Source |
| --- | --- | --- |
| `slot_header` | 12 | slot bytes `0..12`, copied verbatim |
| `nonce` | 24 | slot field |
| `salt` | 16 | slot field |
| `m_cost` | 4 BE | slot field |
| `t_cost` | 4 BE | slot field |
| `p_cost` | 4 BE | slot field |

Total: `12 + 24 + 16 + 4 + 4 + 4 = 64`.

`slot_header` is the exact encoded 12-byte header prefix, not a re-encoded
subset. `slot_type` determines the body layout and the `slot_aad` composition.
Binding `version`, `revision`, `slot_type`, `slot_index`, `slot_count`, `salt`,
KDF costs and `nonce` prevents parameter downgrade, slot substitution,
reordering and revision rollback. Because `slot_index`, `slot_count` and
`revision` are bound into every slot's AAD, any keystore change requires
re-wrapping every slot.

A single-slot credential reset is the one keystore change that leaves all
AAD-bound header fields unchanged: `revision`, `slot_count`, and every
`slot_index` stay fixed, and only the selected slot's `salt`, `nonce`, `params`,
and `wrapped_root_key` are replaced with a new wrapping of the same root key.
Every other slot's AAD and ciphertext therefore remain valid.

## 4. KDF derivation

Both derivations are HKDF-SHA256 with a 32-byte output.

~~~text
PK        = Argon2id(password, salt, m_cost, t_cost, p_cost)
wrap_key  = HKDF(PK, salt = slot.salt || slot_type,
                 info = "sealedit-wrap-key-v1")
node_key  = HKDF(parent_key, salt = seed,
                 info = "sealedit-node-key-v1")
~~~

Here `slot_type` is the 1-byte field of `slot_header` (offset 9).

- `wrap_key` is bound to a single slot: two slots sharing the same `PK` MUST NOT derive the same `wrap_key`.
- `node_key` walks the tree from the root down; `seed` is the 16-byte `parent_node_seed` or `leaf_node_seed` of the header. Maximum path length is `MAX_NODE_DEPTH = 32`.
- Nonces are generated randomly. They MUST NOT be reused under one key. The 192-bit nonce space of XChaCha20-Poly1305 provides roughly 2^64 messages per key at a 2^-32 collision probability; this bound is a specification limit, not an implementation detail.

## 5. Algorithm identifiers

There are **two disjoint id spaces**:

- `aead_id` in the file header identifies the **content AEAD**.
- `slot_type` in the slot header identifies the **slot scheme**, which determines the slot body layout and `slot_aad` composition.

### 5.1 Content AEAD (`aead_id`)

`aead_id` determines the content algorithm and its `nonce_len` and `tag_len`. These lengths determine the header width (`49 + nonce_len`, section 2.1), the content AAD width (section 2.2) and the body tag length (section 2.3).

| `aead_id` | Content AEAD | `nonce_len` | `tag_len` |
| --- | --- | --- | --- |
| `0x01` | XChaCha20-Poly1305 | 24 | 16 |
| `0x02` | AES-256-GCM-SIV | 12 | 16 |

Any other `aead_id` is reserved and MUST be rejected as `UnsupportedAead`. The `0x03` hybrid encapsulation id belongs to the `slot_type` space only and MUST NOT appear as an `aead_id`.

### 5.2 Slot scheme (`slot_type`)

| `slot_type` | Meaning |
| --- | --- |
| `0x01` | Argon2id password slot wrapped with XChaCha20-Poly1305 (24-byte nonce, 16-byte tag), the only registered v1 scheme (section 3.2 body and section 3.3 AAD) |
| `0x02` | Reserved for a slot wrapped with AES-256-GCM-SIV (12-byte nonce, 16-byte tag) |
| `0x03` | **Hybrid encapsulation slot (ML-KEM-768 + XChaCha20-Poly1305)** |

Any other `slot_type` is reserved and MUST be rejected as `UnsupportedSlotType`. Each `slot_type` determines its own body layout and `slot_aad` composition; the 12-byte `slot_header` prefix is common to all schemes.

`0x03` MUST NOT be described as a "post-quantum AEAD". Symmetric AEADs are not the quantum-vulnerable component; KEMs and signatures are. KEM and combiner identifiers are reserved in `slot_type`, never in the `aead_id` space of the content AEAD.

## 6. Invariants

1. **AEAD change chain (normative comment):**
   `aead_id` change => `nonce_len`/`tag_len` change => header width and AAD change => tag fails. Because `content_aad` is the header itself and includes `aead_id`, no AEAD substitution can authenticate under the original tag. `nonce_len` and `tag_len` are looked up from the section 5.1 table for the header's `aead_id`, so a different algorithm's nonce/tag lengths also change the header width and thus the AAD.
2. `generation` is present in both the header and `content_aad`; AEAD integrity alone does not prevent whole-file rollback, so an anti-rollback record is required at the runtime layer.
3. `wrapped_len` MUST equal 48 for `slot_type = 0x01`. Any other value is a hard parse error, not a tolerant read.
4. `revision` is present in the keystore header and in every slot header, and invalidates cached entries when it changes. Because `slot_header` is copied verbatim into `slot_aad`, `revision`, `slot_index` and `slot_count` are authenticated; any keystore change requires re-wrapping every slot. A single-slot credential reset (§3.3) leaves these fields unchanged, so other slots stay valid and cached key material needs no epoch invalidation because the root key is unchanged.
5. The fixed header prefix offsets and widths (0..49), the 12-byte `slot_header` layout and the slot field widths for each `slot_type` are frozen; `content_nonce` width is `nonce_len(aead_id)` from section 5.1 and is the only variable-width field. Adding or moving a fixed field is a v2 format change; adding a section 5.1 `aead_id` row with explicit `nonce_len` and `tag_len` or a section 5.2 `slot_type` row with its own body and AAD is additive.

## 7. Fixed test vectors

Each line below has the form `NAME: HEX`, where `HEX` is the exact byte sequence of the corresponding `vectors::*` constant in `crates/sealedit-core/tests/format_vectors.rs`. Concatenate the hex digits without separators; no whitespace is part of any vector. Two independent sets (A and B) exist for the header, keystore header, slot, content AAD and slot AAD. All fixed vectors use `aead_id = 0x01` (`nonce_len = 24`, `tag_len = 16`), so their headers and content AADs are 73 bytes.

~~~text
HEADER_V1_A: 5345444954310001010000000000000001000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
HEADER_V1_B: 5345444954310001010102030405060708a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7
KEYSTORE_HEADER_V1_A: 5345414c4b455901020000000000000001
KEYSTORE_HEADER_V1_B: 5345414c4b455901010102030405060708
SLOT_V1_A: 010000000000000001010002404142434445464748494a4b4c4d4e4f000100000000000300000004505152535455565758595a5b5c5d5e5f6061626364656667003068696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f9091929394959697
SLOT_V1_B: 010102030405060708010001d0d1d2d3d4d5d6d7d8d9dadbdcdddedf000200000000000400000002e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f700305a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
CONTENT_AAD_V1_A: 5345444954310001010000000000000001000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
CONTENT_AAD_V1_B: 5345444954310001010102030405060708a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7
SLOT_AAD_V1_A: 010000000000000001010002505152535455565758595a5b5c5d5e5f6061626364656667404142434445464748494a4b4c4d4e4f000100000000000300000004
SLOT_AAD_V1_B: 010102030405060708010001e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7d0d1d2d3d4d5d6d7d8d9dadbdcdddedf000200000000000400000002
~~~

By definition `CONTENT_AAD_V1_*` equals `HEADER_V1_*` byte-for-byte; the hex is repeated so the document set is self-contained.

## 8. Single source of truth (G4)

`crates/sealedit-core/tests/format_vectors.rs` and any later `docs/vectors/*.json` MUST NOT contain hand-written expected values derived independently of the generator. `docs/vectors/generate_vectors.rs` (S14.3 / S14.5) is the sole generator for the JSON vectors and must derive them from the frozen field values in sections 2, 3 and 7. This document's section 7 hex lines are machine-checked against `vectors::*` by the `format_vectors` test target.

## 9. Freeze procedure

Verify section 7 against `vectors::*`, obtain review sign-off, then tag `format-v1`. After the tag, a header or slot layout change requires a v2 migration.

# Sealedit v1 Format Specification (Frozen)

Status: **FROZEN** for v1. Gate G1. Every later step uses this layout as the single normative reference. Any change to a field, width, byte order, AAD formula or algorithm id requires a v2 migration, never an in-place edit.

## 1. Conventions

- `||` denotes byte concatenation in the exact order written.
- All multi-byte integers are big-endian (BE) unless stated otherwise.
- Offsets are 0-based from the start of the structure.
- `slot_index` is 0-based and one byte wide; `slot_count` is one byte wide.
- `u64 BE(8)` and `u32 BE(4)` denote fixed-width BE integers.
- Magic values are raw bytes. Hex bytes are written as space-separated two-digit values, for example `53 45 44`. A NUL byte is written as `00`.

## 2. Encrypted file

### 2.1 Header (73 bytes)

| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 7 | `magic` | `53 45 44 49 54 31 00` (ASCII `SEDIT1` plus NUL) |
| 7 | 1 | `version` | `0x01` |
| 8 | 1 | `aead_id` | content AEAD id, see section 5 |
| 9 | 8 | `generation` | `u64 BE(8)`, monotonic per file |
| 17 | 16 | `parent_node_seed` | raw bytes |
| 33 | 16 | `leaf_node_seed` | raw bytes |
| 49 | 24 | `content_nonce` | raw bytes, 24-byte XChaCha20 nonce |

Total: `7 + 1 + 1 + 8 + 16 + 16 + 24 = 73`.

### 2.2 Content AAD (73 bytes)

~~~text
content_aad = magic || version || aead_id || generation
           || parent_node_seed || leaf_node_seed || content_nonce
~~~

`content_aad` is the 73-byte header byte-for-byte. There is no separate length field; the AAD is exactly the header prefix that precedes `ciphertext`.

### 2.3 Body

~~~text
ciphertext || tag(16)
~~~

The tag is 16 bytes for `aead_id = 0x01`. No padding, no length prefix and no trailer beyond the tag.

## 3. Keystore

### 3.1 Keystore header (17 bytes)

| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 7 | `magic` | `53 45 41 4c 4b 45 59` (ASCII `SEALKEY`) |
| 7 | 1 | `version` | `0x01` |
| 8 | 1 | `slot_count` | number of slots |
| 9 | 8 | `revision` | `u64 BE(8)`, monotonic per keystore |

Total: `7 + 1 + 1 + 8 = 17`. The NUL notation in early drafts was a display terminator only; the stored magic is exactly 7 ASCII bytes.

### 3.2 Key slot (104 bytes)

| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 1 | `slot_type` | slot kind |
| 1 | 16 | `salt` | raw bytes |
| 17 | 4 | `m_cost` | `u32 BE(4)`, KiB |
| 21 | 4 | `t_cost` | `u32 BE(4)`, passes |
| 25 | 4 | `p_cost` | `u32 BE(4)`, lanes |
| 29 | 24 | `nonce` | raw bytes, 24-byte XChaCha20 nonce |
| 53 | 1 | `algo_id` | slot wrapping id, see section 5 |
| 54 | 2 | `wrapped_len` | `u16 BE(2)`, MUST be 48 in v1 |
| 56 | 48 | `wrapped_root_key` | 32-byte key plus 16-byte tag |

Total: `1 + 16 + 4 + 4 + 4 + 24 + 1 + 2 + 48 = 104`.

### 3.3 Slot AAD (65 bytes)

~~~text
slot_aad = version || slot_index || slot_type || nonce || salt
        || m_cost || t_cost || p_cost || slot_count || algo_id || revision
~~~

| Component | Size | Source |
| --- | --- | --- |
| `version` | 1 | keystore header |
| `slot_index` | 1 | 0-based position of this slot |
| `slot_type` | 1 | slot field |
| `nonce` | 24 | slot field |
| `salt` | 16 | slot field |
| `m_cost` | 4 BE | slot field |
| `t_cost` | 4 BE | slot field |
| `p_cost` | 4 BE | slot field |
| `slot_count` | 1 | keystore header |
| `algo_id` | 1 | slot field |
| `revision` | 8 BE | keystore header |

Total: `1 + 1 + 1 + 24 + 16 + 4 + 4 + 4 + 1 + 1 + 8 = 65`.

Binding `salt`, KDF costs, `slot_count`, `algo_id` and `revision` prevents parameter downgrade, slot reordering, algorithm substitution and stale-keystore replay.

## 4. KDF derivation

Both derivations are HKDF-SHA256 with a 32-byte output.

~~~text
PK        = Argon2id(password, salt, m_cost, t_cost, p_cost)
wrap_key  = HKDF(PK, salt = slot.salt || slot_type,
                 info = "sealedit-wrap-key-v1")
node_key  = HKDF(parent_key, salt = seed,
                 info = "sealedit-node-key-v1")
~~~

- `wrap_key` is bound to a single slot: two slots sharing the same `PK` MUST NOT derive the same `wrap_key`.
- `node_key` walks the tree from the root down; `seed` is the 16-byte `parent_node_seed` or `leaf_node_seed` of the header. Maximum path length is `MAX_NODE_DEPTH = 32`.
- Nonces are generated randomly. They MUST NOT be reused under one key. The 192-bit nonce space of XChaCha20-Poly1305 provides roughly 2^64 messages per key at a 2^-32 collision probability; this bound is a specification limit, not an implementation detail.

## 5. Algorithm identifiers

There are **two disjoint id spaces**:

- `aead_id` in the file header identifies the **content AEAD**.
- `algo_id` in a slot (also called `slot_algo_id`) identifies the **slot wrapping scheme**.

| `algo_id` | Meaning |
| --- | --- |
| `0x01` | XChaCha20-Poly1305 (24-byte nonce, 16-byte tag), the v1 slot wrapping scheme |
| `0x02` | Reserved for AES-256-GCM-SIV (12-byte nonce, 16-byte tag) |
| `0x03` | **Hybrid encapsulation slot (ML-KEM-768 + XChaCha20-Poly1305)** |

`0x03` MUST NOT be described as a "post-quantum AEAD". Symmetric AEADs are not the quantum-vulnerable component; KEMs and signatures are. KEM and combiner identifiers are reserved in `slot_algo_id`, never in the `aead_id` space of the content AEAD.

## 6. Invariants

1. **AEAD change chain (normative comment):**
   `aead_id` change => `nonce_len`/`tag_len` change => AAD change => tag fails. Because `content_aad` is the header itself and includes `aead_id`, no AEAD substitution can authenticate under the original tag. A different `nonce_len` or `tag_len` also changes the header width and thus the AAD.
2. `generation` is present in both the header and `content_aad`; AEAD integrity alone does not prevent whole-file rollback, so an anti-rollback record is required at the runtime layer.
3. `wrapped_len` MUST equal 48 for `aead_id = 0x01`. Any other value is a hard parse error, not a tolerant read.
4. `revision` is present in both the keystore header and `slot_aad`; cached entries are invalidated when it changes.
5. Field widths above are frozen. Adding a field is a v2 format change.

## 7. Fixed test vectors

Each line below has the form `NAME: HEX`, where `HEX` is the exact byte sequence of the corresponding `vectors::*` constant in `crates/sealedit-core/tests/format_vectors.rs`. Concatenate the hex digits without separators; no whitespace is part of any vector. Two independent sets (A and B) exist for the header, keystore header, slot, content AAD and slot AAD.

~~~text
HEADER_V1_A: 5345444954310001010000000000000001000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
HEADER_V1_B: 5345444954310001010102030405060708a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7
KEYSTORE_HEADER_V1_A: 5345414c4b455901020000000000000001
KEYSTORE_HEADER_V1_B: 5345414c4b455901010102030405060708
SLOT_V1_A: 01404142434445464748494a4b4c4d4e4f000100000000000300000004505152535455565758595a5b5c5d5e5f606162636465666701003068696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f9091929394959697
SLOT_V1_B: 02d0d1d2d3d4d5d6d7d8d9dadbdcdddedf000200000000000400000002e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f70300305a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
CONTENT_AAD_V1_A: 5345444954310001010000000000000001000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
CONTENT_AAD_V1_B: 5345444954310001010102030405060708a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7
SLOT_AAD_V1_A: 010001505152535455565758595a5b5c5d5e5f6061626364656667404142434445464748494a4b4c4d4e4f00010000000000030000000402010000000000000001
SLOT_AAD_V1_B: 010002e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7d0d1d2d3d4d5d6d7d8d9dadbdcdddedf00020000000000040000000201030102030405060708
~~~

By definition `CONTENT_AAD_V1_*` equals `HEADER_V1_*` byte-for-byte; the hex is repeated so the document set is self-contained.

## 8. Single source of truth (G4)

`crates/sealedit-core/tests/format_vectors.rs` and any later `docs/vectors/*.json` MUST NOT contain hand-written expected values derived independently of the generator. `docs/vectors/generate_vectors.rs` (S14.3 / S14.5) is the sole generator for the JSON vectors and must derive them from the frozen field values in sections 2, 3 and 7. This document's section 7 hex lines are machine-checked against `vectors::*` by the `format_vectors` test target.

## 9. Freeze procedure

Verify section 7 against `vectors::*`, obtain review sign-off, then tag `format-v1`. After the tag, a header or slot layout change requires a v2 migration.

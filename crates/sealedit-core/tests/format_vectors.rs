//! Frozen v1 format vectors (G1).
//!
//! `mod vectors` is the single normative byte source for the v1 layout.
//! Tests below only reference these constants; no expected bytes are
//! hand-written elsewhere.
//!
//! S14.3 / S14.5: `docs/vectors/generate_vectors.rs` MUST derive
//! `docs/vectors/*.json` from the frozen field values in FORMAT.md. Do not
//! hand-write expected values into that JSON or into this test file.

mod vectors {
    pub const ALGO_XCHACHA20_POLY1305: u8 = 0x01;
    pub const ALGO_AES256_GCM_SIV_RESERVED: u8 = 0x02;
    pub const ALGO_HYBRID_KEM_SLOT: u8 = 0x03;

    pub const HEADER_V1_A: &[u8] = &[
        // magic(7) b"SEDIT1\0"
        0x53, 0x45, 0x44, 0x49, 0x54, 0x31, 0x00, // version(1), aead_id(1)
        0x01, 0x01, // generation(8, BE)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // parent_node_seed(16)
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, // leaf_node_seed(16)
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, // content_nonce(24)
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
        0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    ];

    pub const HEADER_V1_B: &[u8] = &[
        // magic(7) b"SEDIT1\0"
        0x53, 0x45, 0x44, 0x49, 0x54, 0x31, 0x00, // version(1), aead_id(1)
        0x01, 0x01, // generation(8, BE)
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // parent_node_seed(16)
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
        0xaf, // leaf_node_seed(16)
        0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe,
        0xbf, // content_nonce(24)
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce,
        0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
    ];

    pub const KEYSTORE_HEADER_V1_A: &[u8] = &[
        // magic(7) b"SEALKEY"
        0x53, 0x45, 0x41, 0x4c, 0x4b, 0x45, 0x59, // version(1), slot_count(1)
        0x01, 0x02, // revision(8, BE)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];

    pub const KEYSTORE_HEADER_V1_B: &[u8] = &[
        // magic(7) b"SEALKEY"
        0x53, 0x45, 0x41, 0x4c, 0x4b, 0x45, 0x59, // version(1), slot_count(1)
        0x01, 0x01, // revision(8, BE)
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ];

    pub const SLOT_V1_A: &[u8] = &[
        // slot header(12): version(1), revision(8, BE), slot_type(1),
        // slot_index(1), slot_count(1)
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x02,
        // salt(16)
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f, // m_cost(4, BE)
        0x00, 0x01, 0x00, 0x00, // t_cost(4, BE)
        0x00, 0x00, 0x00, 0x03, // p_cost(4, BE)
        0x00, 0x00, 0x00, 0x04, // nonce(24)
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
        0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, // wrapped_len(2, BE)
        0x00, 0x30, // wrapped_root_key(48)
        0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76,
        0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85,
        0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94,
        0x95, 0x96, 0x97,
    ];

    pub const SLOT_V1_B: &[u8] = &[
        // slot header(12): version(1), revision(8, BE), slot_type(1),
        // slot_index(1), slot_count(1)
        0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x01, 0x00, 0x01,
        // salt(16)
        0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde,
        0xdf, // m_cost(4, BE)
        0x00, 0x02, 0x00, 0x00, // t_cost(4, BE)
        0x00, 0x00, 0x00, 0x04, // p_cost(4, BE)
        0x00, 0x00, 0x00, 0x02, // nonce(24)
        0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee,
        0xef, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, // wrapped_len(2, BE)
        0x00, 0x30, // wrapped_root_key(48)
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a, 0x5a, 0x5a,
    ];

    pub const CONTENT_AAD_V1_A: &[u8] = &[
        // magic(7) b"SEDIT1\0"
        0x53, 0x45, 0x44, 0x49, 0x54, 0x31, 0x00, // version(1), aead_id(1)
        0x01, 0x01, // generation(8, BE)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // parent_node_seed(16)
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, // leaf_node_seed(16)
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, // content_nonce(24)
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
        0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    ];

    pub const CONTENT_AAD_V1_B: &[u8] = &[
        // magic(7) b"SEDIT1\0"
        0x53, 0x45, 0x44, 0x49, 0x54, 0x31, 0x00, // version(1), aead_id(1)
        0x01, 0x01, // generation(8, BE)
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // parent_node_seed(16)
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
        0xaf, // leaf_node_seed(16)
        0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe,
        0xbf, // content_nonce(24)
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce,
        0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
    ];

    pub const SLOT_AAD_V1_A: &[u8] = &[
        // slot header(12), copied verbatim from SLOT_V1_A[0..12]
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x02,
        // nonce(24)
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
        0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, // salt(16)
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f, // m_cost(4, BE)
        0x00, 0x01, 0x00, 0x00, // t_cost(4, BE)
        0x00, 0x00, 0x00, 0x03, // p_cost(4, BE)
        0x00, 0x00, 0x00, 0x04,
    ];

    pub const SLOT_AAD_V1_B: &[u8] = &[
        // slot header(12), copied verbatim from SLOT_V1_B[0..12]
        0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x01, 0x00, 0x01,
        // nonce(24)
        0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee,
        0xef, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, // salt(16)
        0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde,
        0xdf, // m_cost(4, BE)
        0x00, 0x02, 0x00, 0x00, // t_cost(4, BE)
        0x00, 0x00, 0x00, 0x04, // p_cost(4, BE)
        0x00, 0x00, 0x00, 0x02,
    ];
}

use sealedit_core::content::{ContentAead, aead_from_id};
use sealedit_core::error::Error;
use sealedit_core::header::{FILE_FORMAT_VERSION, FileHeader, HEADER_PREFIX_LEN};
use sealedit_core::keystore::{
    KEYSTORE_FORMAT_VERSION, KEYSTORE_HEADER_LEN, Keystore, KeystoreHeader,
};
use sealedit_core::slot::{
    ARGON2_SLOT_AAD_LEN, ARGON2_SLOT_BODY_LEN, ARGON2_SLOT_LEN, ARGON2_SLOT_TYPE, Argon2Slot,
    RegistrySlot, SLOT_HEADER_LEN, Slot, SlotHeader, slot_body_len,
};
use vectors::*;

fn decode_argon2_slot(bytes: &[u8]) -> Argon2Slot {
    let header = SlotHeader::from_bytes(bytes).expect("slot header");
    assert_eq!(header.slot_type(), ARGON2_SLOT_TYPE);
    let body_len = slot_body_len(header.slot_type()).expect("registered slot_type");
    assert_eq!(bytes.len(), SLOT_HEADER_LEN + body_len);
    Argon2Slot::from_parts(header, &bytes[SLOT_HEADER_LEN..]).expect("parse frozen slot")
}

fn decode_registry_slot(bytes: &[u8]) -> RegistrySlot {
    let header = SlotHeader::from_bytes(bytes).expect("slot header");
    let body_len = slot_body_len(header.slot_type()).expect("registered slot_type");
    assert_eq!(bytes.len(), SLOT_HEADER_LEN + body_len);
    RegistrySlot::from_parts(header, &bytes[SLOT_HEADER_LEN..]).expect("parse registered slot")
}

/// The §7 hex strings of FORMAT.md are machine-checked, not hand-reviewed.
const FORMAT_DOC: &str = include_str!("../../../docs/FORMAT.md");

fn doc_hex(name: &str) -> Vec<u8> {
    let marker = format!("{name}: ");
    let line = FORMAT_DOC
        .lines()
        .find(|line| line.starts_with(&marker))
        .unwrap_or_else(|| panic!("missing vector {name} in FORMAT.md"));
    let hex = line.trim_start_matches(&marker).trim();
    assert_eq!(hex.len() % 2, 0, "odd-length hex for {name}");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

#[test]
fn document_vectors_match_frozen_constants() {
    for (name, bytes) in [
        ("HEADER_V1_A", HEADER_V1_A),
        ("HEADER_V1_B", HEADER_V1_B),
        ("KEYSTORE_HEADER_V1_A", KEYSTORE_HEADER_V1_A),
        ("KEYSTORE_HEADER_V1_B", KEYSTORE_HEADER_V1_B),
        ("SLOT_V1_A", SLOT_V1_A),
        ("SLOT_V1_B", SLOT_V1_B),
        ("CONTENT_AAD_V1_A", CONTENT_AAD_V1_A),
        ("CONTENT_AAD_V1_B", CONTENT_AAD_V1_B),
        ("SLOT_AAD_V1_A", SLOT_AAD_V1_A),
        ("SLOT_AAD_V1_B", SLOT_AAD_V1_B),
    ] {
        assert_eq!(
            doc_hex(name).as_slice(),
            bytes,
            "FORMAT.md mismatch: {name}"
        );
    }
}

#[test]
fn header_length_and_nonce_width_follow_aead_id() {
    for header in [HEADER_V1_A, HEADER_V1_B] {
        let aead = aead_from_id(header[8]).expect("vector aead_id is supported");
        assert_eq!(aead.id(), ALGO_XCHACHA20_POLY1305);
        assert_eq!(header.len(), HEADER_PREFIX_LEN + aead.nonce_len());
        assert_eq!(HEADER_PREFIX_LEN, 49);
        assert_eq!(aead.nonce_len(), 24);
        assert_eq!(aead.tag_len(), 16);
        assert_eq!(&header[0..7], b"SEDIT1\0");
        assert_eq!(header[7], 0x01);
        assert_eq!(header[8], ALGO_XCHACHA20_POLY1305);
        assert_eq!(header[49..].len(), aead.nonce_len());
    }
    assert_eq!(&HEADER_V1_A[9..17], &1u64.to_be_bytes());
    assert_eq!(&HEADER_V1_B[9..17], &0x0102030405060708u64.to_be_bytes());
}

#[test]
fn content_aad_is_the_header_byte_for_byte() {
    for aad in [CONTENT_AAD_V1_A, CONTENT_AAD_V1_B] {
        let aead = aead_from_id(aad[8]).expect("vector aead_id is supported");
        assert_eq!(aad.len(), HEADER_PREFIX_LEN + aead.nonce_len());
    }
    assert_eq!(CONTENT_AAD_V1_A, HEADER_V1_A);
    assert_eq!(CONTENT_AAD_V1_B, HEADER_V1_B);
    assert_eq!(CONTENT_AAD_V1_A.len(), 73);
}

#[test]
fn keystore_header_layout_is_17_bytes() {
    for header in [KEYSTORE_HEADER_V1_A, KEYSTORE_HEADER_V1_B] {
        assert_eq!(header.len(), 17);
        assert_eq!(&header[0..7], b"SEALKEY");
        assert_eq!(header[7], 0x01);
    }
    assert_eq!(KEYSTORE_HEADER_V1_A[8], 0x02);
    assert_eq!(&KEYSTORE_HEADER_V1_A[9..17], &1u64.to_be_bytes());
    assert_eq!(KEYSTORE_HEADER_V1_B[8], 0x01);
    assert_eq!(
        &KEYSTORE_HEADER_V1_B[9..17],
        &0x0102030405060708u64.to_be_bytes()
    );
}

#[test]
fn slot_layout_is_114_bytes() {
    for slot in [SLOT_V1_A, SLOT_V1_B] {
        assert_eq!(slot.len(), 114);
        assert_eq!(slot[0], 0x01);
        assert_eq!(slot[9], ALGO_XCHACHA20_POLY1305);
        assert_eq!(&slot[40..64].len(), &24);
        assert_eq!(&slot[64..66], &48u16.to_be_bytes());
        assert_eq!(slot[66..114].len(), 48);
    }
    assert_eq!(&SLOT_V1_A[0..12], &SLOT_AAD_V1_A[0..12]);
    assert_eq!(SLOT_V1_A[1..9], 1u64.to_be_bytes());
    assert_eq!(SLOT_V1_A[10], 0);
    assert_eq!(SLOT_V1_A[11], 2);
    assert_eq!(&SLOT_V1_A[12..28], &SLOT_AAD_V1_A[36..52]);
    assert_eq!(&SLOT_V1_A[28..32], &65536u32.to_be_bytes());
    assert_eq!(&SLOT_V1_A[32..36], &3u32.to_be_bytes());
    assert_eq!(&SLOT_V1_A[36..40], &4u32.to_be_bytes());
    assert_eq!(&SLOT_V1_A[40..64], &SLOT_AAD_V1_A[12..36]);

    assert_eq!(&SLOT_V1_B[0..12], &SLOT_AAD_V1_B[0..12]);
    assert_eq!(SLOT_V1_B[1..9], 0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(SLOT_V1_B[10], 0);
    assert_eq!(SLOT_V1_B[11], 1);
    assert_eq!(&SLOT_V1_B[12..28], &SLOT_AAD_V1_B[36..52]);
    assert_eq!(&SLOT_V1_B[28..32], &131072u32.to_be_bytes());
    assert_eq!(&SLOT_V1_B[32..36], &4u32.to_be_bytes());
    assert_eq!(&SLOT_V1_B[36..40], &2u32.to_be_bytes());
    assert_eq!(&SLOT_V1_B[40..64], &SLOT_AAD_V1_B[12..36]);
}

#[test]
fn slot_aad_layout_is_64_bytes_with_header_prefix() {
    for (aad, slot) in [(SLOT_AAD_V1_A, SLOT_V1_A), (SLOT_AAD_V1_B, SLOT_V1_B)] {
        assert_eq!(aad.len(), 64);
        assert_eq!(&aad[0..12], &slot[0..12]);
        assert_eq!(&aad[12..36], &slot[40..64]);
        assert_eq!(&aad[36..52], &slot[12..28]);
        assert_eq!(&aad[52..64], &slot[28..40]);
    }
    assert_eq!(&SLOT_AAD_V1_A[52..56], &65536u32.to_be_bytes());
    assert_eq!(&SLOT_AAD_V1_A[56..60], &3u32.to_be_bytes());
    assert_eq!(&SLOT_AAD_V1_A[60..64], &4u32.to_be_bytes());

    assert_eq!(&SLOT_AAD_V1_B[52..56], &131072u32.to_be_bytes());
    assert_eq!(&SLOT_AAD_V1_B[56..60], &4u32.to_be_bytes());
    assert_eq!(&SLOT_AAD_V1_B[60..64], &2u32.to_be_bytes());
}

#[test]
fn aead_id_change_invariant() {
    // Invariant (FORMAT.md §6.1):
    // aead_id change => nonce_len/tag_len change => AAD change => tag fails.
    // content_aad IS the header, so an aead_id substitution is authenticated
    // away before any tag check can succeed under the original key/nonce.
    let mut tampered = HEADER_V1_A.to_vec();
    tampered[8] = ALGO_AES256_GCM_SIV_RESERVED;
    assert_ne!(tampered.as_slice(), CONTENT_AAD_V1_A);
    assert_eq!(tampered.len(), CONTENT_AAD_V1_A.len());
}

#[test]
fn slot_type_0x03_is_a_hybrid_slot_not_a_pq_aead() {
    assert_eq!(ALGO_HYBRID_KEM_SLOT, 0x03);
    // 0x03 lives in the slot_type space only and has no registered v1 scheme.
    let header = SlotHeader::new(1, ALGO_HYBRID_KEM_SLOT, 0, 1);
    assert!(matches!(
        slot_body_len(ALGO_HYBRID_KEM_SLOT),
        Err(Error::UnsupportedSlotType(0x03))
    ));
    assert!(matches!(
        RegistrySlot::from_parts(header, &SLOT_V1_A[12..]),
        Err(Error::UnsupportedSlotType(0x03))
    ));
    assert_ne!(HEADER_V1_A[8], ALGO_HYBRID_KEM_SLOT);
    assert_ne!(HEADER_V1_B[8], ALGO_HYBRID_KEM_SLOT);
}

#[test]
fn file_header_round_trips_frozen_vectors_byte_for_byte() {
    for bytes in [HEADER_V1_A, HEADER_V1_B] {
        let header = FileHeader::from_bytes(bytes).expect("parse frozen header");
        assert_eq!(header.version(), FILE_FORMAT_VERSION);
        assert_eq!(header.aead_id(), ALGO_XCHACHA20_POLY1305);
        assert_eq!(header.header_len(), 73);
        assert_eq!(header.to_bytes().as_slice(), bytes);
    }

    let a = FileHeader::from_bytes(HEADER_V1_A).expect("parse header A");
    assert_eq!(a.generation(), 1);
    assert_eq!(a.parent_node_seed(), &HEADER_V1_A[17..33]);
    assert_eq!(a.leaf_node_seed(), &HEADER_V1_A[33..49]);
    assert_eq!(a.content_nonce(), &HEADER_V1_A[49..73]);

    let b = FileHeader::from_bytes(HEADER_V1_B).expect("parse header B");
    assert_eq!(b.generation(), 0x0102_0304_0506_0708);

    let rebuilt = FileHeader::new(
        ALGO_XCHACHA20_POLY1305,
        1,
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ],
        [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ],
        HEADER_V1_A[49..73].to_vec(),
    )
    .expect("build header A");
    assert_eq!(rebuilt.to_bytes().as_slice(), HEADER_V1_A);
    assert_eq!(rebuilt, a);
}

#[test]
fn file_header_length_follows_aead_id() {
    let nonce = vec![0xaa; 12];
    let header = FileHeader::new(
        ALGO_AES256_GCM_SIV_RESERVED,
        7,
        [0x11; 16],
        [0x22; 16],
        nonce.clone(),
    )
    .expect("build AES header");

    let bytes = header.to_bytes();
    assert_eq!(bytes.len(), 61);
    assert_eq!(bytes[8], ALGO_AES256_GCM_SIV_RESERVED);
    assert_eq!(&bytes[49..], nonce.as_slice());

    let parsed = FileHeader::from_bytes(&bytes).expect("parse AES header");
    assert_eq!(parsed, header);
    assert_eq!(parsed.header_len(), 61);
}

#[test]
fn file_header_rejects_unsupported_version() {
    for version in [0x00, 0x02, 0xff] {
        let mut bytes = HEADER_V1_A.to_vec();
        bytes[7] = version;

        let err = FileHeader::from_bytes(&bytes).expect_err("version must be rejected");
        assert!(
            matches!(err, Error::UnsupportedVersion(rejected) if rejected == version),
            "unexpected error for version {version:#04x}: {err:?}"
        );
    }
}

#[test]
fn file_header_rejects_unsupported_aead() {
    for id in [0x00, 0x03, 0x04, 0xff] {
        let mut bytes = HEADER_V1_A.to_vec();
        bytes[8] = id;

        let err = FileHeader::from_bytes(&bytes).expect_err("aead_id must be rejected");
        assert!(
            matches!(err, Error::UnsupportedAead(rejected) if rejected == id),
            "unexpected error for aead_id {id:#04x}: {err:?}"
        );
    }
}

#[test]
fn file_header_rejects_bad_magic_and_lengths() {
    let mut bad_magic = HEADER_V1_A.to_vec();
    bad_magic[0] ^= 0x01;
    assert!(matches!(
        FileHeader::from_bytes(&bad_magic),
        Err(Error::InvalidMagic)
    ));

    for len in [0usize, 7, 8, 48, 72] {
        let err =
            FileHeader::from_bytes(&HEADER_V1_A[..len]).expect_err("short header must be rejected");
        assert!(
            matches!(err, Error::InvalidHeaderLen { actual, .. } if actual == len),
            "unexpected error for length {len}: {err:?}"
        );
    }

    let mut long = HEADER_V1_A.to_vec();
    long.push(0);
    assert!(matches!(
        FileHeader::from_bytes(&long),
        Err(Error::InvalidHeaderLen {
            expected: 73,
            actual: 74
        })
    ));

    let mut wrong_aead_width = HEADER_V1_A.to_vec();
    wrong_aead_width[8] = ALGO_AES256_GCM_SIV_RESERVED;
    assert!(matches!(
        FileHeader::from_bytes(&wrong_aead_width),
        Err(Error::InvalidHeaderLen {
            expected: 61,
            actual: 73
        })
    ));
}

#[test]
fn file_header_constructor_validates_aead_and_nonce_length() {
    assert!(matches!(
        FileHeader::new(0x03, 1, [0u8; 16], [0u8; 16], vec![0u8; 24]),
        Err(Error::UnsupportedAead(0x03))
    ));
    assert!(matches!(
        FileHeader::new(
            ALGO_XCHACHA20_POLY1305,
            1,
            [0u8; 16],
            [0u8; 16],
            vec![0u8; 12]
        ),
        Err(Error::InvalidNonceLen {
            expected: 24,
            actual: 12
        })
    ));
}

#[test]
fn keystore_header_round_trips_frozen_vectors_byte_for_byte() {
    for bytes in [KEYSTORE_HEADER_V1_A, KEYSTORE_HEADER_V1_B] {
        let header = KeystoreHeader::from_bytes(bytes).expect("parse frozen keystore header");
        assert_eq!(header.version(), KEYSTORE_FORMAT_VERSION);
        assert_eq!(header.header_len(), KEYSTORE_HEADER_LEN);
        assert_eq!(header.to_bytes().as_slice(), bytes);
    }

    let a = KeystoreHeader::from_bytes(KEYSTORE_HEADER_V1_A).expect("parse keystore header A");
    assert_eq!(a.slot_count(), 2);
    assert_eq!(a.revision(), 1);

    let b = KeystoreHeader::from_bytes(KEYSTORE_HEADER_V1_B).expect("parse keystore header B");
    assert_eq!(b.slot_count(), 1);
    assert_eq!(b.revision(), 0x0102_0304_0506_0708);
    assert_eq!(
        KeystoreHeader::new(2, 1).to_bytes().as_slice(),
        KEYSTORE_HEADER_V1_A
    );
}

#[test]
fn keystore_header_rejects_bad_magic_version_and_lengths() {
    let mut bad_magic = KEYSTORE_HEADER_V1_A.to_vec();
    bad_magic[0] ^= 0x01;
    assert!(matches!(
        KeystoreHeader::from_bytes(&bad_magic),
        Err(Error::InvalidMagic)
    ));

    let mut bad_version = KEYSTORE_HEADER_V1_A.to_vec();
    bad_version[7] = 0x02;
    assert!(matches!(
        KeystoreHeader::from_bytes(&bad_version),
        Err(Error::UnsupportedVersion(0x02))
    ));

    for len in [0usize, 7, 8, 9, 16] {
        assert!(matches!(
            KeystoreHeader::from_bytes(&KEYSTORE_HEADER_V1_A[..len]),
            Err(Error::InvalidHeaderLen { expected, actual })
                if expected == KEYSTORE_HEADER_LEN && actual == len
        ));
    }

    let mut long = KEYSTORE_HEADER_V1_A.to_vec();
    long.push(0);
    assert!(matches!(
        KeystoreHeader::from_bytes(&long),
        Err(Error::InvalidHeaderLen {
            expected: KEYSTORE_HEADER_LEN,
            actual: 18
        })
    ));
}

#[test]
fn slot_codec_round_trips_frozen_vectors_byte_for_byte() {
    for bytes in [SLOT_V1_A, SLOT_V1_B] {
        let slot = decode_argon2_slot(bytes);
        assert_eq!(bytes.len(), ARGON2_SLOT_LEN);
        assert_eq!(ARGON2_SLOT_LEN, SLOT_HEADER_LEN + ARGON2_SLOT_BODY_LEN);
        assert_eq!(ARGON2_SLOT_AAD_LEN, SLOT_HEADER_LEN + 24 + 16 + 12);
        assert_eq!(slot.to_bytes().as_slice(), bytes);
        assert_eq!(slot.slot_len(), 114);
        assert_eq!(
            slot.header(),
            &SlotHeader::from_bytes(bytes).expect("header")
        );
    }
}

#[test]
fn keystore_container_round_trips_header_and_slots() {
    let header = KeystoreHeader::from_bytes(KEYSTORE_HEADER_V1_B).expect("parse header B");
    let slot = decode_registry_slot(SLOT_V1_B);
    let keystore = Keystore::new(header, vec![slot]).expect("build keystore");

    let mut expected = KEYSTORE_HEADER_V1_B.to_vec();
    expected.extend_from_slice(SLOT_V1_B);
    assert_eq!(keystore.to_bytes(), expected);

    let parsed = Keystore::from_bytes(&expected).expect("parse keystore");
    assert_eq!(parsed.header(), &header);
    assert_eq!(parsed.slots().len(), 1);
    assert_eq!(parsed.slots()[0].to_bytes().as_slice(), SLOT_V1_B);
    assert_eq!(parsed.to_bytes(), expected);
}

#[test]
fn empty_keystore_maps_to_no_slot() {
    let empty_header = KeystoreHeader::new(0, 7);
    assert_eq!(empty_header.slot_count(), 0);
    assert!(matches!(
        Keystore::from_bytes(&empty_header.to_bytes()),
        Err(Error::NoSlot)
    ));
    assert!(matches!(
        Keystore::new(empty_header, Vec::new()),
        Err(Error::NoSlot)
    ));
}

#[test]
fn keystore_container_rejects_mismatched_slot_count_and_length() {
    let header = KeystoreHeader::new(2, 1);
    let slot = decode_registry_slot(SLOT_V1_A);
    assert!(matches!(
        Keystore::new(header, vec![slot]),
        Err(Error::InvalidSlotCount {
            expected: 2,
            actual: 1
        })
    ));

    let mut bytes = KEYSTORE_HEADER_V1_B.to_vec();
    bytes.extend_from_slice(&SLOT_V1_B[..SLOT_V1_B.len() - 1]);
    assert!(matches!(
        Keystore::from_bytes(&bytes),
        Err(Error::InvalidSlotLen { .. })
    ));

    let mut long = KEYSTORE_HEADER_V1_B.to_vec();
    long.extend_from_slice(SLOT_V1_B);
    long.push(0);
    assert!(matches!(
        Keystore::from_bytes(&long),
        Err(Error::InvalidSlotLen { .. })
    ));
}

#[test]
fn vector_sets_are_distinct() {
    assert_ne!(HEADER_V1_A, HEADER_V1_B);
    assert_ne!(KEYSTORE_HEADER_V1_A, KEYSTORE_HEADER_V1_B);
    assert_ne!(SLOT_V1_A, SLOT_V1_B);
    assert_ne!(CONTENT_AAD_V1_A, CONTENT_AAD_V1_B);
    assert_ne!(SLOT_AAD_V1_A, SLOT_AAD_V1_B);
}

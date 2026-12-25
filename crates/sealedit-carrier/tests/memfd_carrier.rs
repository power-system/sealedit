use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use sealedit_carrier::memfd::MemfdCarrier;
use sealedit_core::carrier::Carrier;
use sealedit_core::error::Error;

#[test]
fn write_seal_and_readback_preserves_plaintext() {
    let plaintext = b"line one\nline two\n";
    let mut carrier = MemfdCarrier::new().expect("create memfd carrier");

    carrier.write_plaintext(plaintext).expect("write plaintext");

    let mut editor_view = File::open(carrier.editor_path()).expect("open editor path");
    let mut seen = Vec::new();
    editor_view
        .read_to_end(&mut seen)
        .expect("read editor path");
    assert_eq!(seen, plaintext);

    let readback = carrier
        .seal_and_readback()
        .expect("seal and readback succeeds");
    assert_eq!(readback.as_slice(), plaintext);
}

#[test]
fn readback_before_seal_is_rejected() {
    let mut carrier = MemfdCarrier::new().expect("create memfd carrier");
    carrier.write_plaintext(b"draft").expect("write plaintext");

    assert!(matches!(carrier.readback(), Err(Error::CarrierNotSealed)));
}

#[test]
fn write_after_seal_is_rejected() {
    let mut carrier = MemfdCarrier::new().expect("create memfd carrier");
    carrier.write_plaintext(b"final").expect("write plaintext");
    carrier.seal().expect("seal");

    assert!(matches!(
        carrier.write_plaintext(b"more"),
        Err(Error::CarrierSealed)
    ));
    assert_eq!(carrier.readback().expect("readback").as_slice(), b"final");
}

#[test]
fn readback_comes_from_fd_not_a_cached_copy() {
    let mut carrier = MemfdCarrier::new().expect("create memfd carrier");
    carrier
        .write_plaintext(b"original text")
        .expect("write plaintext");

    // Simulate an external editor rewriting the carrier through its path.
    let mut editor = OpenOptions::new()
        .write(true)
        .open(carrier.editor_path())
        .expect("open carrier for editing");
    editor.write_all(b"edited!").expect("editor writes");
    editor.set_len(7).expect("editor truncates");
    drop(editor);

    let readback = carrier
        .seal_and_readback()
        .expect("seal and readback succeeds");
    assert_eq!(readback.as_slice(), b"edited!");
}

#[test]
fn consecutive_writes_append_in_order() {
    let mut carrier = MemfdCarrier::new().expect("create memfd carrier");
    carrier.write_plaintext(b"abc").expect("write first chunk");
    carrier.write_plaintext(b"def").expect("write second chunk");

    assert_eq!(
        carrier.seal_and_readback().expect("readback").as_slice(),
        b"abcdef"
    );
}

#[test]
fn empty_carrier_seals_and_reads_back_empty() {
    let mut carrier = MemfdCarrier::new().expect("create memfd carrier");

    assert!(
        carrier
            .seal_and_readback()
            .expect("empty readback")
            .as_slice()
            .is_empty()
    );
}

#[test]
fn sealed_carrier_rejects_writes_through_editor_path() {
    let mut carrier = MemfdCarrier::new().expect("create memfd carrier");
    carrier
        .write_plaintext(b"immutable")
        .expect("write plaintext");
    carrier.seal().expect("seal");

    let mut editor = OpenOptions::new()
        .read(true)
        .write(true)
        .open(carrier.editor_path())
        .expect("open sealed carrier");
    editor.seek(SeekFrom::Start(0)).expect("seek");
    let result = editor.write_all(b"tamper");
    assert!(
        result.is_err(),
        "sealed carrier must reject writes through inherited path"
    );
}

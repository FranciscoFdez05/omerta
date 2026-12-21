//! Public key decoding (binary and armored).
#![no_main]

use libfuzzer_sys::fuzz_target;
use omerta_core::PublicKeyBundle;

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = PublicKeyBundle::from_bytes(data) {
        assert_eq!(key.to_bytes(), data);
        let _ = key.fingerprint();
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = PublicKeyBundle::from_armored(text);
    }
});

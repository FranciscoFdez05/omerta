//! Whole-file signature verification on arbitrary input (needs no key, so
//! it exercises header parsing plus streaming over the payload).
#![no_main]

use libfuzzer_sys::fuzz_target;
use omerta_core::stream::verify_signature_only;

fuzz_target!(|data: &[u8]| {
    let _ = verify_signature_only(data);
});

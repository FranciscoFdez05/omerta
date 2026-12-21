//! Header parser: must never panic, and whatever it accepts must re-encode
//! to exactly the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use omerta_core::Header;

fuzz_target!(|data: &[u8]| {
    if let Ok((header, used)) = Header::parse(data) {
        let encoded = header.encode().expect("a parsed header must encode");
        assert_eq!(&encoded[..], &data[..used]);
        let (streamed, raw) = Header::read_from(&mut &data[..]).expect("stream parse agrees");
        assert_eq!(streamed, header);
        assert_eq!(raw.len(), used);
    }
});

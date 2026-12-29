//! Serpent fixed to 256-bit keys.
//!
//! The `serpent` crate accepts 128 to 256-bit keys at run time but declares a
//! 128-bit `KeySize`, which is what generic modes such as EAX pick up. This
//! wrapper only changes the declared key size; the cipher is the crate's.

use eax::cipher::consts::{U16, U32};
use eax::cipher::{
    BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, Key, KeyInit, KeySizeUser,
};
use serpent::Serpent;

#[derive(Clone)]
pub(crate) struct Serpent256(Serpent);

impl KeySizeUser for Serpent256 {
    type KeySize = U32;
}

impl KeyInit for Serpent256 {
    fn new(key: &Key<Self>) -> Self {
        Self(Serpent::new_from_slice(key).expect("256-bit keys are valid"))
    }
}

impl BlockSizeUser for Serpent256 {
    type BlockSize = U16;
}

impl BlockCipherEncrypt for Serpent256 {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = U16>) {
        self.0.encrypt_with_backend(f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NESSIE Serpent-256-128, set 1, vector 0: key 80 00..00, zero block.
    #[test]
    fn nessie_256_bit_vector() {
        let mut key = [0u8; 32];
        key[0] = 0x80;
        let mut block = [0u8; 16].into();
        Serpent256::new(&key.into()).encrypt_block(&mut block);
        let expected: [u8; 16] = [
            0xa2, 0x23, 0xaa, 0x12, 0x88, 0x46, 0x3c, 0x0e, 0x2b, 0xe3, 0x8e, 0xbd, 0x82, 0x56,
            0x16, 0xc0,
        ];
        assert_eq!(<[u8; 16]>::from(block), expected);
    }
}

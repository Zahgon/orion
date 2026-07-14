
use crate::errors::UnknownCryptoError;
use core::marker::PhantomData;

pub trait TestableKem<K: PartialEq, C: PartialEq + AsRef<[u8]>> {
    fn keygen(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), UnknownCryptoError>;

    fn ciphertext_from_bytes(b: &[u8]) -> Result<C, UnknownCryptoError>;

    fn encap(ek: &[u8]) -> Result<(K, C), UnknownCryptoError>;

    fn decap(dk: &[u8], c: &C) -> Result<K, UnknownCryptoError>;
}

pub struct KemTester<T, K, C> {
    _kem: PhantomData<T>,
    _return_type_k: PhantomData<K>,
    _return_type_c: PhantomData<C>,
}

impl<T, K, C> KemTester<T, K, C>
where
    T: TestableKem<K, C>,
    K: PartialEq + core::fmt::Debug,
    C: PartialEq + core::fmt::Debug + AsRef<[u8]>,
{
    pub fn run_all_tests(seed: &[u8]) { panic!("STUB: not implemented") }

    fn keygen_encap_decap_roundtrip(seed: &[u8]) { panic!("STUB: not implemented") }

    fn decap_wrong_key_implicit_reject(seed: &[u8]) { panic!("STUB: not implemented") }

    fn decap_wrong_ciphertext_implicit_reject(seed: &[u8]) { panic!("STUB: not implemented") }

    fn encap_twice_then_decap(seed: &[u8]) { panic!("STUB: not implemented") }
}


use crate::errors::UnknownCryptoError;
use crate::hazardous::ecc::x25519;
use crate::hazardous::kdf::hkdf;

pub use crate::hazardous::ecc::x25519::PrivateKey;
pub use crate::hazardous::ecc::x25519::PublicKey;

construct_secret_key! {
    
    (SharedSecret, test_shared_key, 32, 32)
}

pub struct DhKem {}

impl DhKem {
    
    pub const KEM_ID: u16 = 0x0020;

    pub const HPKE_VERSION_ID: &'static str = "HPKE-v1";

    const N_SECRET: u16 = 32;

    fn labeled_extract(
        salt: &[u8],
        label: &[u8; 7],
        ikm: &[u8],
    ) -> Result<hkdf::sha256::Tag, UnknownCryptoError> { panic!("STUB: not implemented") }

    fn labeled_expand(
        prk: &hkdf::sha256::Tag,
        label: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), UnknownCryptoError> { panic!("STUB: not implemented") }

    fn extract_and_expand(
        dh: &[u8],
        kem_context: &[u8],
        out: &mut [u8],
    ) -> Result<(), UnknownCryptoError> { panic!("STUB: not implemented") }

    #[cfg(feature = "safe_api")]
    #[cfg_attr(docsrs, doc(cfg(feature = "safe_api")))]
    
    pub fn generate_keypair() -> Result<(PrivateKey, PublicKey), UnknownCryptoError> { panic!("STUB: not implemented") }

    pub fn derive_keypair(ikm: &[u8]) -> Result<(PrivateKey, PublicKey), UnknownCryptoError> { panic!("STUB: not implemented") }

    #[cfg(feature = "safe_api")]
    #[cfg_attr(docsrs, doc(cfg(feature = "safe_api")))]
    
    pub fn encap(
        public_recipient: &PublicKey,
    ) -> Result<(SharedSecret, PublicKey), UnknownCryptoError> { panic!("STUB: not implemented") }

    pub fn encap_deterministic(
        public_recipient: &PublicKey,
        secret_ephemeral: PrivateKey,
    ) -> Result<(SharedSecret, PublicKey), UnknownCryptoError> { panic!("STUB: not implemented") }

    pub fn decap(
        public_ephemeral: &PublicKey,
        secret_recipient: &PrivateKey,
    ) -> Result<SharedSecret, UnknownCryptoError> { panic!("STUB: not implemented") }

    #[cfg(feature = "safe_api")]
    #[cfg_attr(docsrs, doc(cfg(feature = "safe_api")))]
    
    pub fn auth_encap(
        public_recipient: &PublicKey,
        secret_sender: &PrivateKey,
    ) -> Result<(SharedSecret, PublicKey), UnknownCryptoError> { panic!("STUB: not implemented") }

    pub fn auth_encap_deterministic(
        public_recipient: &PublicKey,
        secret_sender: &PrivateKey,
        secret_ephemeral: PrivateKey,
    ) -> Result<(SharedSecret, PublicKey), UnknownCryptoError> { panic!("STUB: not implemented") }

    pub fn auth_decap(
        public_ephemeral: &PublicKey,
        secret_recipient: &PrivateKey,
        public_sender: &PublicKey,
    ) -> Result<SharedSecret, UnknownCryptoError> { panic!("STUB: not implemented") }
}

#[cfg(test)]
mod public {
    #[cfg(feature = "safe_api")]
    use crate::hazardous::ecc::x25519::{PrivateKey, PublicKey};
    use crate::hazardous::kem::x25519_hkdf_sha256::*;

    #[test]
    fn error_on_short_ikm() {
        assert!(DhKem::derive_keypair(&[0u8; 31]).is_err());
        assert!(DhKem::derive_keypair(&[0u8; 32]).is_ok());
        assert!(DhKem::derive_keypair(&[0u8; 65]).is_ok());
    }

    #[test]
    fn encap_deterministic() {
        let (_secret, public) = DhKem::derive_keypair(&[123u8; 32]).unwrap();
        let (secret_eph1, _public_eph) = DhKem::derive_keypair(&[123u8; 32]).unwrap();
        let (secret_eph2, _public_eph) = DhKem::derive_keypair(&[123u8; 32]).unwrap();

        let (shared_secret1, public_eph1) =
            DhKem::encap_deterministic(&public, secret_eph1).unwrap();
        let (shared_secret2, public_eph2) =
            DhKem::encap_deterministic(&public, secret_eph2).unwrap();

        assert_eq!(shared_secret1, shared_secret2);
        assert_eq!(public_eph1, public_eph2);
    }

    #[test]
    #[cfg(feature = "safe_api")]
    fn encap_decap_roundtrip() {
        let recipient_secret = PrivateKey::generate();
        let recipient_public = PublicKey::try_from(&recipient_secret).unwrap();

        let (shared_secret_1, public_eph) = DhKem::encap(&recipient_public).unwrap();
        let shared_secret_2 = DhKem::decap(&public_eph, &recipient_secret).unwrap();

        assert_eq!(shared_secret_1, shared_secret_2);
    }

    #[test]
    #[cfg(feature = "safe_api")]
    fn auth_encap_decap_roundtrip() {
        let sender_secret = PrivateKey::generate();
        let sender_public = PublicKey::try_from(&sender_secret).unwrap();

        let recipient_secret = PrivateKey::generate();
        let recipient_public = PublicKey::try_from(&recipient_secret).unwrap();

        let (shared_secret_1, public_eph) =
            DhKem::auth_encap(&recipient_public, &sender_secret).unwrap();
        let shared_secret_2 =
            DhKem::auth_decap(&public_eph, &recipient_secret, &sender_public).unwrap();

        assert_eq!(shared_secret_1, shared_secret_2);
    }
}

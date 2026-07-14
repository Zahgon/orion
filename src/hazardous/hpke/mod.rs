
use private::HpkeEncapKey;
use private::HpkePrivateKey;
use private::HpkePublicKey;

mod mode;
mod suite;
mod x25519_sha256_chacha20poly1305;

pub use mode::ModeAuth;
pub use mode::ModeAuthPsk;
pub use mode::ModeBase;
pub use mode::ModePsk;
pub use x25519_sha256_chacha20poly1305::DHKEM_X25519_SHA256_CHACHA20;

pub(crate) mod private {

    pub trait HpkePublicKey {}

    pub trait HpkeEncapKey {}

    pub trait HpkePrivateKey {}
}

impl HpkePrivateKey for crate::hazardous::kem::x25519_hkdf_sha256::PrivateKey {}
impl HpkePublicKey for crate::hazardous::kem::x25519_hkdf_sha256::PublicKey {}
impl HpkeEncapKey for crate::hazardous::kem::x25519_hkdf_sha256::PublicKey {}

#[derive(Clone, Debug, PartialEq)]

pub enum Role {
    
    Sender,
    
    Recipient,
}

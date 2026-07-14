
use super::fe::*;
use super::re::*;
use super::serialization::bytes_to_bits;

use crate::errors::UnknownCryptoError;
use crate::hazardous::hash::sha3::{shake128, shake256};

pub fn sample_ntt(seed: &[u8; 32], ij: &[u8; 2]) -> Result<RingElementNTT, UnknownCryptoError> { panic!("STUB: not implemented") }

pub fn sample_poly_cbd(
    seed: &[u8],
    b: u8,
    prf_out: &mut [u8],
    bits: &mut [u8],
    eta: usize,
) -> Result<RingElement, UnknownCryptoError> { panic!("STUB: not implemented") }

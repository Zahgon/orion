
pub mod sha3_224;

pub mod sha3_256;

pub mod sha3_384;

pub mod sha3_512;

pub mod shake128;

pub mod shake256;

use crate::errors::UnknownCryptoError;
use core::fmt::Debug;
#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccakf<const ROUNDS: usize>(state: &mut [u64; 25]) { panic!("STUB: not implemented") }

#[allow(clippy::erasing_op)]
#[allow(clippy::identity_op)]

fn theta(state: &mut [u64; 25], buf: &mut [u64; 5]) { panic!("STUB: not implemented") }

fn rho_and_pi(state: &mut [u64; 25], buf: &mut [u64; 5]) { panic!("STUB: not implemented") }

#[allow(clippy::identity_op)]

fn chi(state: &mut [u64; 25], buf: &mut [u64; 5]) { panic!("STUB: not implemented") }

fn iota(state: &mut [u64; 25], round: usize) { panic!("STUB: not implemented") }

#[test]
fn test_full_round() {
    let mut state = [0u64; 25];
    let expected_state_from_zero = [
        0xF1258F7940E1DDE7,
        0x84D5CCF933C0478A,
        0xD598261EA65AA9EE,
        0xBD1547306F80494D,
        0x8B284E056253D057,
        0xFF97A42D7F8E6FD4,
        0x90FEE5A0A44647C4,
        0x8C5BDA0CD6192E76,
        0xAD30A6F71B19059C,
        0x30935AB7D08FFC64,
        0xEB5AA93F2317D635,
        0xA9A6E6260D712103,
        0x81A57C16DBCF555F,
        0x43B831CD0347C826,
        0x01F22F1A11A5569F,
        0x05E5635A21D9AE61,
        0x64BEFEF28CC970F2,
        0x613670957BC46611,
        0xB87C5A554FD00ECB,
        0x8C3EE88A1CCF32C8,
        0x940C7922AE3A2614,
        0x1841F924A2C509E4,
        0x16F53526E70465C2,
        0x75F644E97F30A13B,
        0xEAF1FF7B5CECA249,
    ];
    let expected_state_rerun = [
        0x2D5C954DF96ECB3C,
        0x6A332CD07057B56D,
        0x093D8D1270D76B6C,
        0x8A20D9B25569D094,
        0x4F9C4F99E5E7F156,
        0xF957B9A2DA65FB38,
        0x85773DAE1275AF0D,
        0xFAF4F247C3D810F7,
        0x1F1B9EE6F79A8759,
        0xE4FECC0FEE98B425,
        0x68CE61B6B9CE68A1,
        0xDEEA66C4BA8F974F,
        0x33C43D836EAFB1F5,
        0xE00654042719DBD9,
        0x7CF8A9F009831265,
        0xFD5449A6BF174743,
        0x97DDAD33D8994B40,
        0x48EAD5FC5D0BE774,
        0xE3B8C8EE55B7B03C,
        0x91A0226E649E42E9,
        0x900E3129E7BADD7B,
        0x202A9EC5FAA3CCE8,
        0x5B3402464E1C3DB6,
        0x609F4E62A44C1059,
        0x20D06CD26A8FBF5C,
    ];

    keccakf::<24>(&mut state);
    assert_eq!(&state, &expected_state_from_zero);
    keccakf::<24>(&mut state);
    assert_eq!(&state, &expected_state_rerun);
}

#[derive(Clone)]

pub(crate) struct Sha3<const RATE: usize> {
    pub(crate) state: [u64; 25],
    pub(crate) buffer: [u8; RATE],
    pub(crate) capacity: usize,
    leftover: usize,
    is_finalized: bool,
}

#[cfg(feature = "zeroize")]
impl<const RATE: usize> Drop for Sha3<RATE> {
    fn drop(&mut self) { panic!("STUB: not implemented") }
}

impl<const RATE: usize> Debug for Sha3<RATE> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { panic!("STUB: not implemented") }
}

impl<const RATE: usize> Sha3<RATE> {
    
    pub(crate) fn _new(capacity: usize) -> Self { panic!("STUB: not implemented") }

    pub(crate) fn process_block(&mut self, data: Option<&[u8]>) { panic!("STUB: not implemented") }

    pub(crate) fn _reset(&mut self) { panic!("STUB: not implemented") }

    pub(crate) fn _update(&mut self, data: &[u8]) -> Result<(), UnknownCryptoError> { panic!("STUB: not implemented") }

    pub(crate) fn _finalize(&mut self, dest: &mut [u8]) -> Result<(), UnknownCryptoError> { panic!("STUB: not implemented") }

    #[cfg(test)]
    
    pub(crate) fn compare_state_to_other(&self, other: &Self) {
        for idx in 0..25 {
            assert_eq!(self.state[idx], other.state[idx]);
        }
        assert_eq!(self.buffer, other.buffer);
        assert_eq!(self.capacity, other.capacity);
        assert_eq!(self.leftover, other.leftover);
        assert_eq!(self.is_finalized, other.is_finalized);
    }
}

#[derive(Clone)]

pub(crate) struct Shake<const RATE: usize> {
    pub(crate) state: [u64; 25],
    pub(crate) buffer: [u8; RATE],
    pub(crate) capacity: usize,
    
    until_absorb: usize,
    to_squeeze: usize,
    
    is_finalized: bool,
}

#[cfg(feature = "zeroize")]
impl<const RATE: usize> Drop for Shake<RATE> {
    fn drop(&mut self) { panic!("STUB: not implemented") }
}

impl<const RATE: usize> Debug for Shake<RATE> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { panic!("STUB: not implemented") }
}

impl<const RATE: usize> Shake<RATE> {
    
    fn state_to_buffer(&mut self) { panic!("STUB: not implemented") }

    pub(crate) fn _new(capacity: usize) -> Self { panic!("STUB: not implemented") }

    pub(crate) fn process_block(&mut self, data: Option<&[u8]>) { panic!("STUB: not implemented") }

    pub(crate) fn _reset(&mut self) { panic!("STUB: not implemented") }

    pub(crate) fn _absorb(&mut self, data: &[u8]) -> Result<(), UnknownCryptoError> { panic!("STUB: not implemented") }

    pub(crate) fn _squeeze(&mut self, dest: &mut [u8]) -> Result<(), UnknownCryptoError> { panic!("STUB: not implemented") }

    #[cfg(test)]
    
    pub(crate) fn compare_state_to_other(&self, other: &Self) {
        for idx in 0..25 {
            assert_eq!(self.state[idx], other.state[idx]);
        }
        assert_eq!(self.buffer, other.buffer);
        assert_eq!(self.capacity, other.capacity);
        assert_eq!(self.until_absorb, other.until_absorb);
        assert_eq!(self.to_squeeze, other.to_squeeze);
        assert_eq!(self.is_finalized, other.is_finalized);
    }
}

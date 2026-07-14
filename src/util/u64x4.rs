
#[derive(Clone, Copy, Default)]
pub(crate) struct U64x4(
    pub(crate) u64,
    pub(crate) u64,
    pub(crate) u64,
    pub(crate) u64,
);

impl core::ops::BitXor for U64x4 {
    type Output = Self;

    fn bitxor(self, _rhs: Self) -> Self::Output { panic!("STUB: not implemented") }
}

impl core::ops::BitXorAssign for U64x4 {
    fn bitxor_assign(&mut self, _rhs: Self) { panic!("STUB: not implemented") }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for U64x4 {
    fn zeroize(&mut self) { panic!("STUB: not implemented") }
}

#[cfg(test)]
impl PartialEq<U64x4> for U64x4 {
    fn eq(&self, other: &Self) -> bool { panic!("STUB: not implemented") }
}

impl U64x4 {
    #[must_use]
    pub(crate) const fn wrapping_add(self, _rhs: Self) -> Self {
        Self(
            self.0.wrapping_add(_rhs.0),
            self.1.wrapping_add(_rhs.1),
            self.2.wrapping_add(_rhs.2),
            self.3.wrapping_add(_rhs.3),
        )
    }

    #[must_use]
    pub(crate) const fn shl_1(self) -> Self {
        Self(self.1, self.2, self.3, self.0)
    }

    #[must_use]
    pub(crate) const fn shl_2(self) -> Self {
        Self(self.2, self.3, self.0, self.1)
    }

    #[must_use]
    pub(crate) const fn shl_3(self) -> Self {
        Self(self.3, self.0, self.1, self.2)
    }

    #[must_use]
    pub(crate) const fn rotate_right(self, n: u32) -> Self {
        Self(
            self.0.rotate_right(n),
            self.1.rotate_right(n),
            self.2.rotate_right(n),
            self.3.rotate_right(n),
        )
    }

    pub(crate) fn store_into_le(self, slice_in: &mut [u8]) { panic!("STUB: not implemented") }
}

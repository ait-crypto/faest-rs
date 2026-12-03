// SPDX-License-Identifier: MIT
//! GF(4) = GF(2)[X] / (X^2 + X + 1), stored as a + bX in two bits.

use std::ops::{Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Sub, SubAssign};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Gf4(u8);

impl Gf4 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const ELEMENTS: [Self; 4] = [Self(0), Self(1), Self(2), Self(3)];

    pub fn from_bits(bits: u8) -> Self {
        assert!(bits < 4, "GF(4) encoding exceeds two bits");
        Self(bits)
    }

    pub fn to_bits(self) -> u8 {
        self.0
    }

    pub fn pow(self, exponent: usize) -> Self {
        (0..exponent).fold(Self::ONE, |r, _| r * self)
    }

    pub fn inverse(self) -> Self {
        assert_ne!(self, Self::ZERO, "zero has no inverse in GF(4)");
        self * self
    }
}

impl Add for Gf4 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl Sub for Gf4 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        self + rhs
    }
}

impl Neg for Gf4 {
    type Output = Self;

    fn neg(self) -> Self {
        self
    }
}

impl Mul for Gf4 {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        const PRODUCTS: [[u8; 4]; 4] = [[0, 0, 0, 0], [0, 1, 2, 3], [0, 2, 3, 1], [0, 3, 1, 2]];
        Self(PRODUCTS[self.0 as usize][rhs.0 as usize])
    }
}

impl Div for Gf4 {
    type Output = Self;

    fn div(self, rhs: Self) -> Self {
        self * rhs.inverse()
    }
}

macro_rules! impl_assign {
    ($trait:ident, $method:ident, $op:tt) => {
        impl $trait for Gf4 {
            fn $method(&mut self, rhs: Self) {
                *self = *self $op rhs;
            }
        }
    };
}

impl_assign!(AddAssign, add_assign, +);
impl_assign!(SubAssign, sub_assign, -);
impl_assign!(MulAssign, mul_assign, *);
impl_assign!(DivAssign, div_assign, /);

#[cfg(test)]
mod tests {
    use super::Gf4;

    #[test]
    fn field_arithmetic() {
        for a in Gf4::ELEMENTS {
            assert_eq!(Gf4::from_bits(a.to_bits()), a);
            assert_eq!(a + Gf4::ZERO, a);
            assert_eq!(a + a, Gf4::ZERO);
            assert_eq!(a - a, Gf4::ZERO);
            assert_eq!(-a, a);
            assert_eq!(a * Gf4::ONE, a);
            assert_eq!(a * Gf4::ZERO, Gf4::ZERO);
            if a != Gf4::ZERO {
                assert_eq!(a * a.inverse(), Gf4::ONE);
            }
            for b in Gf4::ELEMENTS {
                assert_eq!(a + b, b + a);
                assert_eq!(a * b, b * a);
                if b != Gf4::ZERO {
                    assert_eq!((a / b) * b, a);
                }
                for c in Gf4::ELEMENTS {
                    assert_eq!(a * (b + c), a * b + a * c);
                    assert_eq!((a * b) * c, a * (b * c));
                }
            }
        }
        let x = Gf4::from_bits(2);
        assert_eq!(x * x + x + Gf4::ONE, Gf4::ZERO);
    }

    #[test]
    #[should_panic(expected = "zero has no inverse")]
    fn inverse_of_zero() {
        Gf4::ZERO.inverse();
    }
}

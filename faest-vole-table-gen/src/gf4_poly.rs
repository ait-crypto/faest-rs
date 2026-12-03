// SPDX-License-Identifier: MIT
//! Polynomials over GF(4), stored in ascending coefficient order.

use std::ops::{Add, Mul, Rem};

use crate::gf4::Gf4;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Gf4Poly(Vec<Gf4>);

impl Gf4Poly {
    pub fn coefficients(&self) -> &[Gf4] {
        &self.0
    }

    pub fn into_coefficients(self) -> Vec<Gf4> {
        self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&c| c == Gf4::ZERO)
    }

    pub fn mul_x(&self) -> Self {
        let mut coefficients = self.0.clone();
        coefficients.insert(0, Gf4::ZERO);
        Self(coefficients)
    }

    pub fn has_root(&self) -> bool {
        Gf4::ELEMENTS
            .into_iter()
            .any(|t| self.0.iter().rev().fold(Gf4::ZERO, |l, &r| l * t + r) == Gf4::ZERO)
    }
}

impl From<Vec<Gf4>> for Gf4Poly {
    fn from(coefficients: Vec<Gf4>) -> Self {
        Self(coefficients)
    }
}

impl Add<Gf4> for Gf4Poly {
    type Output = Self;

    fn add(mut self, rhs: Gf4) -> Self {
        if self.0.is_empty() {
            self.0.push(rhs);
        } else {
            self.0[0] += rhs;
        }
        self
    }
}

impl Mul<&Gf4Poly> for &Gf4Poly {
    type Output = Gf4Poly;

    fn mul(self, rhs: &Gf4Poly) -> Gf4Poly {
        if self.0.is_empty() || rhs.0.is_empty() {
            return Gf4Poly::default();
        }

        let mut out = vec![Gf4::ZERO; self.0.len() + rhs.0.len() - 1];
        for (i, &x) in self.0.iter().enumerate() {
            for (j, &y) in rhs.0.iter().enumerate() {
                out[i + j] += x * y;
            }
        }

        Gf4Poly(out)
    }
}

impl Rem<&Gf4Poly> for &Gf4Poly {
    type Output = Gf4Poly;

    fn rem(self, rhs: &Gf4Poly) -> Gf4Poly {
        let d = rhs
            .0
            .iter()
            .rposition(|&c| c != Gf4::ZERO)
            .expect("cannot reduce modulo the zero polynomial");
        let leading_inverse = rhs.0[d].inverse();
        let mut w = self.0.clone();
        for i in (d..w.len()).rev() {
            let c = w[i] * leading_inverse;
            for j in 0..=d {
                w[i - d + j] += c * rhs.0[j];
            }
        }
        // Keep the fixed width used by the tower's coordinate vectors.
        w.resize(d, Gf4::ZERO);
        Gf4Poly(w)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiplication_and_reduction() {
        let x = Gf4::from_bits(2);
        let a = Gf4Poly::from(vec![x, Gf4::ONE]);
        let b = Gf4Poly::from(vec![Gf4::ONE, x]);
        let product = &a * &b;
        assert_eq!(product.coefficients(), &[x, x, x]);
        assert!((&product % &a).is_zero());
        assert!((&product % &b).is_zero());

        let modulus = Gf4Poly::from(vec![Gf4::ONE, Gf4::ONE, Gf4::ONE]);
        let square = Gf4Poly::from(vec![Gf4::ZERO, Gf4::ZERO, Gf4::ONE]);
        assert_eq!((&square % &modulus).coefficients(), &[Gf4::ONE, Gf4::ONE]);
        assert!((&Gf4Poly::default() * &a).is_zero());
        assert_eq!((&a % &modulus).coefficients(), a.coefficients());
    }
}

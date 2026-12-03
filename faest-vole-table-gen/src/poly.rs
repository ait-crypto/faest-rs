// SPDX-License-Identifier: MIT
//! Polynomials over F2, with bit i representing the coefficient of X^i.

use std::{
    iter,
    ops::{Add, AddAssign, BitAnd, BitOr, BitOrAssign, BitXor, BitXorAssign, Mul, Rem},
};

use num_bigint::BigUint;

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Poly(BigUint);

impl Poly {
    /// Multiplies the polynomial by X^k.
    pub fn mul_x_pow(&self, k: usize) -> Self {
        Self(&self.0 << k)
    }

    pub fn num_bits(&self) -> usize {
        self.0.bits() as usize
    }

    pub fn bit(&self, i: u64) -> bool {
        self.0.bit(i)
    }

    pub fn set_bit(&mut self, i: u64, value: bool) {
        self.0.set_bit(i, value);
    }

    pub fn to_u64_digits(&self) -> Vec<u64> {
        self.0.to_u64_digits()
    }

    pub fn parity(&self) -> bool {
        self.0.count_ones() & 1 != 0
    }

    pub fn is_irreducible(&self) -> bool {
        let n = degree(self);
        if n == 0 {
            return false;
        }
        if n == 1 {
            return true;
        }
        if !self.bit(0) || xpow(self, n) != bit(1) % self {
            return false;
        }
        let mut factors = std::collections::BTreeSet::new();
        let mut v = n;
        let mut d = 2;
        while d * d <= v {
            while v.is_multiple_of(d) {
                factors.insert(d);
                v /= d;
            }
            d += 1;
        }
        if v > 1 {
            factors.insert(v);
        }
        factors
            .into_iter()
            .all(|q| gcd(self.clone(), (xpow(self, n / q) + bit(1)) % self) == one())
    }
}

impl<T> From<T> for Poly
where
    BigUint: From<T>,
{
    fn from(value: T) -> Self {
        Self(BigUint::from(value))
    }
}

macro_rules! impl_binary_op {
    ($trait:ident, $method:ident, $inner:ident) => {
        impl $trait<&Poly> for &Poly {
            type Output = Poly;

            fn $method(self, rhs: &Poly) -> Poly {
                Poly((&self.0).$inner(&rhs.0))
            }
        }

        impl $trait<Poly> for &Poly {
            type Output = Poly;

            fn $method(self, rhs: Poly) -> Poly {
                Poly((&self.0).$inner(rhs.0))
            }
        }

        impl $trait<&Poly> for Poly {
            type Output = Poly;

            fn $method(self, rhs: &Poly) -> Poly {
                Poly(self.0.$inner(&rhs.0))
            }
        }

        impl $trait<Poly> for Poly {
            type Output = Poly;

            fn $method(self, rhs: Poly) -> Poly {
                Poly(self.0.$inner(rhs.0))
            }
        }
    };
}

macro_rules! impl_assign_op {
    ($trait:ident, $method:ident, $inner:ident) => {
        impl $trait<&Poly> for Poly {
            fn $method(&mut self, rhs: &Poly) {
                self.0.$inner(&rhs.0);
            }
        }

        impl $trait<Poly> for Poly {
            fn $method(&mut self, rhs: Poly) {
                self.0.$inner(rhs.0);
            }
        }
    };
}

// FIXME: these leak
impl_binary_op!(BitAnd, bitand, bitand);
impl_binary_op!(BitOr, bitor, bitor);
impl_assign_op!(BitOrAssign, bitor_assign, bitor_assign);

// Addition over GF(2) is coefficient-wise XOR.
impl_binary_op!(Add, add, bitxor);
impl_assign_op!(AddAssign, add_assign, bitxor_assign);

impl Mul<&Poly> for &Poly {
    type Output = Poly;

    fn mul(self, rhs: &Poly) -> Poly {
        bits(rhs).fold(zero(), |r, i| r + self.mul_x_pow(i))
    }
}

impl Mul<Poly> for &Poly {
    type Output = Poly;

    fn mul(self, rhs: Poly) -> Poly {
        self * &rhs
    }
}

impl Mul<&Poly> for Poly {
    type Output = Poly;

    fn mul(self, rhs: &Poly) -> Poly {
        &self * rhs
    }
}

impl Mul<Poly> for Poly {
    type Output = Poly;

    fn mul(self, rhs: Poly) -> Poly {
        &self * &rhs
    }
}

pub fn zero() -> Poly {
    Poly::from(0u8)
}

pub fn one() -> Poly {
    Poly::from(1u8)
}

pub fn bit(i: usize) -> Poly {
    Poly(BigUint::from(1u8) << i)
}

pub fn bits(a: &Poly) -> impl Iterator<Item = usize> + '_ {
    a.0.iter_u64_digits().enumerate().flat_map(|(i, mut w)| {
        iter::from_fn(move || {
            if w == 0 {
                return None;
            }
            let j = w.trailing_zeros() as usize;
            w &= w - 1;
            Some(64 * i + j)
        })
    })
}

pub fn degree(a: &Poly) -> usize {
    assert!(a.num_bits() > 0, "degree of zero");
    a.num_bits() - 1
}

pub fn divmod(mut a: Poly, b: &Poly) -> (Poly, Poly) {
    let d = degree(b);
    let mut q = zero();
    while a.num_bits() > 0 && degree(&a) >= d {
        let s = degree(&a) - d;
        q.set_bit(s as u64, true);
        a += b.mul_x_pow(s);
    }
    (q, a)
}

impl Rem<&Poly> for Poly {
    type Output = Poly;

    fn rem(self, rhs: &Poly) -> Poly {
        divmod(self, rhs).1
    }
}

impl Rem<Poly> for Poly {
    type Output = Poly;

    fn rem(self, rhs: Poly) -> Poly {
        self % &rhs
    }
}

impl Rem<&Poly> for &Poly {
    type Output = Poly;

    fn rem(self, rhs: &Poly) -> Poly {
        self.clone() % rhs
    }
}

impl Rem<Poly> for &Poly {
    type Output = Poly;

    fn rem(self, rhs: Poly) -> Poly {
        self % &rhs
    }
}

pub fn mulmod(a: &Poly, b: &Poly, m: &Poly) -> Poly {
    (a * b) % m
}

pub fn gcd(mut a: Poly, mut b: Poly) -> Poly {
    while b != zero() {
        let r = a % &b;
        a = b;
        b = r;
    }
    a
}

pub fn inverse(a: &Poly, m: &Poly) -> Poly {
    let (mut r0, mut r1, mut s0, mut s1) = (m.clone(), a % m, zero(), one());
    while r1 != zero() {
        let (q, r) = divmod(r0, &r1);
        r0 = r1;
        r1 = r;
        let ns = s0 + (&q * &s1);
        s0 = s1;
        s1 = ns;
    }
    assert_eq!(r0, one(), "polynomials are not coprime");
    s0 % m
}

pub fn pow(a: &Poly, e: usize) -> Poly {
    (0..e).fold(one(), |r, _| r * a)
}

fn xpow(f: &Poly, k: usize) -> Poly {
    (0..k).fold(bit(1) % f, |r, _| mulmod(&r, &r, f))
}

pub fn combine(mask: &Poly, rows: &[Poly]) -> Poly {
    bits(mask).fold(zero(), |r, i| r + &rows[i])
}

pub fn reduction(q: &Poly, ncols: usize) -> Vec<Poly> {
    let mut rows = vec![zero(); degree(q)];
    let mut cur = one();
    for j in 0..ncols {
        for i in bits(&cur) {
            rows[i].set_bit(j as u64, true);
        }
        cur = cur.mul_x_pow(1) % q;
    }
    rows
}

pub fn left_inverse(rows: &[Poly], ncols: usize) -> Vec<Poly> {
    let mut work: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.clone(), bit(i)))
        .collect();
    let mut used = vec![false; rows.len()];
    let mut pivots = Vec::new();
    for c in 0..ncols {
        let p = (0..rows.len())
            .find(|&i| !used[i] && work[i].0.bit(c as u64))
            .expect("evaluation map is not full rank");
        used[p] = true;
        pivots.push(p);
        let (pr, pt) = work[p].clone();
        for (i, (r, t)) in work.iter_mut().enumerate() {
            if i != p && r.bit(c as u64) {
                *r += &pr;
                *t += &pt;
            }
        }
    }
    pivots.into_iter().map(|p| work[p].1.clone()).collect()
}

pub fn product(moduli: &[Poly]) -> Poly {
    moduli.iter().fold(one(), |a, b| a * b)
}

pub fn crt_cols(moduli: &[Poly]) -> Vec<Poly> {
    let mt = product(moduli);
    let mut cols = Vec::new();
    for m in moduli {
        let (q, r) = divmod(mt.clone(), m);
        assert_eq!(r, zero(), "tree modulus does not divide M_tree");
        let e = mulmod(&q, &inverse(&q, m), &mt);
        for i in 0..degree(m) {
            cols.push(e.mul_x_pow(i) % &mt);
        }
    }
    cols
}

pub fn modulus(lambda: usize) -> Poly {
    match lambda {
        128 | 192 => bit(lambda) + bit(7) + bit(2) + bit(1) + one(),
        256 => bit(256) + bit(10) + bit(5) + bit(2) + one(),
        _ => panic!("unsupported FAEST modulus"),
    }
}

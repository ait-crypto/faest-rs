use core::{
    array,
    fmt::Debug,
    iter::zip,
    mem,
    num::Wrapping,
    ops::{
        Add, AddAssign, BitAnd, BitAndAssign, BitOr, BitXor, BitXorAssign, Mul, MulAssign, Neg,
        Shl, Shr, Sub, SubAssign,
    },
};

use hybrid_array::{
    Array,
    typenum::{U16, U24, U32, U48, U72, U96},
};
#[cfg(test)]
use rand::{
    Rng,
    distr::{Distribution, StandardUniform},
};

use crate::fields::BaseField;

use super::{ExtensionField, Field, GF8, GF64, Square};

/// U128_LOWER_MASK = 0xFFFFFFFFFFFFFFFF
#[cfg(target_arch = "x86_64")]
const U128_LOWER_MASK: u128 = u64::MAX as u128;

/// Takes two 128-bit integers `x = x_l + 2^64 * x_h` and `y = y_l + 2^64 y_h`.
///
/// Returns `y_h + 2^64 x_l`.
#[cfg(target_arch = "x86_64")]
#[inline]
const fn allignr_8bytes(x: u128, y: u128) -> u128 {
    x << 64 ^ y >> 64
}

#[cfg(target_arch = "x86_64")]
#[inline]
const fn combine_poly128s_5(&x: &[u128; 5]) -> [u128; 3] {
    [
        x[0] ^ x[1] << 64,
        x[2] ^ allignr_8bytes(x[3], x[1]),
        x[3] >> 64 ^ x[4],
    ]
}

#[cfg(target_arch = "x86_64")]
#[inline]
const fn combine_poly128s_7(x: &[u128; 7]) -> [u128; 4] {
    [
        x[0] ^ x[1] << 64,
        x[2] ^ allignr_8bytes(x[3], x[1]),
        x[4] ^ allignr_8bytes(x[5], x[3]),
        x[5] >> 64 ^ x[6],
    ]
}

/// Perform a carry-less multiplication of two 64-bit polynomials over the finite field GF(2).
///
/// This function takes the lower halves of both lhs and rhs.
#[cfg(target_arch = "x86_64")]
#[inline]
fn u128_clmul_ll(lhs: u128, rhs: u128) -> u128 {
    u128_clmul_64(lhs as u64, rhs as u64)
}

/// Perform a carry-less multiplication of two 64-bit polynomials over the finite field GF(2).
///
/// This function takes the upper halves of both lhs and rhs.
#[cfg(target_arch = "x86_64")]
#[inline]
fn u128_clmul_hh(lhs: u128, rhs: u128) -> u128 {
    u128_clmul_64((lhs >> 64) as u64, (rhs >> 64) as u64)
}

/// Perform a carry-less multiplication of two 64-bit polynomials over the finite field GF(2).
///
/// This function takes the lower half of lhs and the upper half of rhs.
#[cfg(target_arch = "x86_64")]
#[inline]
fn u128_clmul_lh(lhs: u128, rhs: u128) -> u128 {
    u128_clmul_64(lhs as u64, (rhs >> 64) as u64)
}

// TODO: decide how to handle CPUs where mul is not CT, see https://bearssl.org/ctmul.html
#[cfg(target_arch = "x86_64")]
#[inline]
fn u128_clmul_64(lhs: u64, rhs: u64) -> u128 {
    // BearSSL's multiplication with holes: https://bearssl.org/constanttime.html#ghash-for-gcm
    // Split each operand by bit position modulo four.
    // Clear the low 4 bits of lhs so each integer product sums at most 15 terms into a coefficient.
    // Each sum then fits in four bits, and masking extracts its parity.
    const MASK: u128 = 0x1111_1111_1111_1111_1111_1111_1111_1111;
    const MASKS: [u128; 4] = [MASK, MASK << 1, MASK << 2, MASK << 3];

    let [x0, x1, x2, x3] = MASKS.map(|mask| Wrapping(u128::from((lhs & !0xf) & mask as u64)));
    let [y0, y1, y2, y3] = MASKS.map(|mask| Wrapping(u128::from(rhs & mask as u64)));

    let z0 = ((x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)).0 & MASKS[0];
    let z1 = ((x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)).0 & MASKS[1];
    let z2 = ((x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)).0 & MASKS[2];
    let z3 = ((x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)).0 & MASKS[3];

    // Add back the four terms omitted from the low nibble.
    let (lhs, rhs) = (u128::from(lhs), u128::from(rhs));
    let bit0 = rhs & 0u128.wrapping_sub(lhs & 1);
    let bit1 = (rhs << 1) & 0u128.wrapping_sub((lhs >> 1) & 1);
    let bit2 = (rhs << 2) & 0u128.wrapping_sub((lhs >> 2) & 1);
    let bit3 = (rhs << 3) & 0u128.wrapping_sub((lhs >> 3) & 1);
    (z0 | z1 | z2 | z3) ^ bit0 ^ bit1 ^ bit2 ^ bit3
}

/// Splits `lhs` and `rhs` into four 64-bit polynomials over GF(2) and uses [`u128_clmul_64`] to perform karatsuba multiplication.
///
/// Returns the resulting 256-bit polynomial `res` in uncombined form (i.e., `lhs * rhs = res[0] + 2^64 * res[1] + 2^128 * res[2]`).
#[cfg(target_arch = "x86_64")]
#[inline]
fn karatsuba_mul_128_uncombined(lhs: u128, rhs: u128) -> [u128; 3] {
    let lo = u128_clmul_ll(lhs, rhs);
    let hi = u128_clmul_hh(lhs, rhs);

    let lhs_sum = (lhs >> 64) ^ lhs & U128_LOWER_MASK;
    let rhs_sum = (rhs >> 64) ^ rhs & U128_LOWER_MASK;
    let mid = u128_clmul_ll(lhs_sum, rhs_sum) ^ lo ^ hi;

    [lo, mid, hi]
}

/// Splits `lhs` and `rhs` into four 64-bit polynomials over GF(2) and uses [`u128_clmul_64`] to perform karatsuba multiplication.
///
/// Returns the resulting 256-bit polynomial `res` (i.e., `lhs * rhs = res[0] + 2^128 * res[1]`).
#[cfg(target_arch = "x86_64")]
#[inline]
fn karatsuba_mul_128(lhs: u128, rhs: u128) -> [u128; 2] {
    let lo = u128_clmul_ll(lhs, rhs);
    let hi = u128_clmul_hh(lhs, rhs);

    let lhs_sum = (lhs >> 64) ^ lhs & U128_LOWER_MASK;
    let rhs_sum = (rhs >> 64) ^ rhs & U128_LOWER_MASK;
    let mid = u128_clmul_ll(lhs_sum, rhs_sum) ^ lo ^ hi;

    [lo ^ mid << 64, hi ^ mid >> 64]
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn karatsuba_mul_128_uninterpolated_other_sum(
    x: u128,
    y: u128,
    x_for_sum: u128,
    y_for_sum: u128,
) -> [u128; 3] {
    let x0y0 = u128_clmul_ll(x, y);
    let x1y1 = u128_clmul_hh(x, y);
    let x1_cat_y0 = allignr_8bytes(y_for_sum, x_for_sum);
    let xsum = x_for_sum ^ x1_cat_y0; // Reult in low 64 bits
    let ysum = y_for_sum ^ x1_cat_y0; // Reult in high 64 bits
    let xsum_ysum = u128_clmul_lh(xsum, ysum);

    [x0y0, xsum_ysum, x1y1]
}

/// Helper trait that define "alphas" for calculating embedings as part of [`ByteCombine`]
pub(crate) trait Alphas: Sized {
    const ALPHA: [Self; 7];
}

/// Helper trait that define "sigmas" for calculating Gaolis conjugates
pub(crate) trait Sigmas: Sized {
    const SIGMA: [Self; 9];
}

/// "Marker" trait for the larger binary Galois fields, i.e., [GF128], [GF192] and [GF256].
///
/// This trait requires an implementation of [From] for a byte slice. This may
/// panic in principle, but the implementation ensures that this function is
/// only called with slices of the correct length.
pub(crate) trait BigGaloisField:
    Field
    + FromBit
    + Copy
    + Mul<u8, Output = Self>
    + Mul<GF64, Output = Self>
    + Square<Output = Self>
    + ByteCombine
    + ByteCombineConstants
    + SquareBytes
    + ByteCombineSquared
    + Sigmas
    + Debug
where
    Self: for<'a> From<&'a [u8]>,
    Self: for<'a> AddAssign<&'a Self>,
    Self: for<'a> Add<&'a Self, Output = Self>,
    Self: for<'a> SubAssign<&'a Self>,
    Self: for<'a> Sub<&'a Self, Output = Self>,
    Self: for<'a> MulAssign<&'a Self>,
    Self: for<'a> Mul<&'a Self, Output = Self>,
{
}

/// Trait providing methods for "byte combination"
pub trait ByteCombine: Field {
    /// "Combine" field elements
    fn byte_combine(x: &[Self; 8]) -> Self;

    /// "Combine" field elements
    ///
    /// This is the same as [`Self::byte_combine`] but takes a slice instead. It
    /// panics if the slice has less than `8` elements.
    fn byte_combine_slice(x: &[Self]) -> Self;

    /// "Combine" bits
    ///
    /// This is equivalient to calling the other functions with each bit
    /// expressed a `0` or `1` field elements.`
    fn byte_combine_bits(x: u8) -> Self;
}

/// Pre-computed values from [`ByteCombine`]
pub trait ByteCombineConstants: Field {
    /// Equivalent `ByteCombing::byte_combine_bits(2)`
    const BYTE_COMBINE_2: Self;
}

// Trait providing methods for byte squaring, where each byte is represented by 8 field elements.
pub trait SquareBytes: Field {
    fn square_byte(x: &[Self]) -> [Self; 8];
    fn square_byte_inplace(x: &mut [Self]);
}

impl<T> SquareBytes for T
where
    T: BigGaloisField,
{
    fn square_byte(x: &[Self]) -> [Self; 8] {
        let mut sq = [<Self as Field>::ZERO; 8];
        sq[0] = x[0] + x[4] + x[6];
        sq[2] = x[1] + x[5];
        sq[4] = x[2] + x[4] + x[7];
        sq[5] = x[5] + x[6];
        sq[6] = x[3] + x[5];
        sq[7] = x[6] + x[7];

        sq[1] = x[4] + sq[7];
        sq[3] = x[5] + sq[1];

        sq
    }

    fn square_byte_inplace(x: &mut [Self]) {
        let (i2, i4, i5, i6) = (x[2], x[4], x[5], x[6]);

        // x0 = x0 + x4 + x6
        x[0] += x[4] + x[6];
        // x2 = x1 + x5
        x[2] = x[1] + x[5];
        // x4 = x4 + x2 + x7
        x[4] += i2 + x[7];
        // x5 = x5 + x6
        x[5] += x[6];
        // x6 = x3 + x5
        x[6] = x[3] + i5;
        // x7 = x6 + x7
        x[7] += i6;

        // x1 = x4 + (x6 + x7)
        x[1] = i4 + x[7];
        // x3 = x5 + (x4 + x6 + x7)
        x[3] = i5 + x[1];
    }
}

/// Trait providing methods for "squared byte combination"
pub trait ByteCombineSquared: Field {
    /*
    /// "Square and Combine" field elements.
    ///
    /// Each input field element is associated to a bit. The function computes bitwise squaring of the input and combines the result.
    fn byte_combine_sq(x: &[Self; 8]) -> Self;
    */

    /// "Square and Combine" field elements
    ///
    /// This is the same as [`Self::byte_combine_sq`] but takes a slice instead. It
    /// panics if the slice has less than `8` elements.
    fn byte_combine_sq_slice(x: &[Self]) -> Self;

    /// "Square and Combine" bits
    ///
    /// This is equivalient to calling the other functions with each bit
    /// expressed a `0` or `1` field elements.`
    fn byte_combine_bits_sq(x: u8) -> Self;
}

// blanket implementation of byte combine squared

impl<F> ByteCombineSquared for F
where
    F: Field + SquareBytes + ByteCombine,
{
    fn byte_combine_sq_slice(x: &[Self]) -> Self {
        Self::byte_combine(&Self::square_byte(x))
    }

    fn byte_combine_bits_sq(x: u8) -> Self {
        Self::byte_combine_bits(GF8::square_bits(x))
    }
}

// Trait providing for deriving a field element from a bit value
pub trait FromBit: Field {
    /// Takes the first bit from the input byte `x`, and returns the respective Field representation.
    fn from_bit(x: u8) -> Self;
}

/// Binary galois field for larger sizes (e.g., 128 bits and above)
#[derive(Debug, Clone, PartialEq, Eq, Copy)]
pub struct BigGF<T, const N: usize, const LENGTH: usize>(pub(crate) [T; N]);

impl<T, const N: usize, const LENGTH: usize> Default for BigGF<T, N, LENGTH>
where
    T: Default + Copy,
{
    fn default() -> Self {
        Self([Default::default(); N])
    }
}

// generic implementation of FromBit

impl<T, const N: usize, const LENGTH: usize> FromBit for BigGF<T, N, LENGTH>
where
    Self: Field + ApplyMask<T, Output = Self>,
    u8: ToMask<T>,
{
    fn from_bit(x: u8) -> Self {
        Self::ONE.apply_mask(x.to_mask_bit(0))
    }
}

// generic implementation of ByteCombine

impl<T, const N: usize, const LENGTH: usize> ByteCombine for BigGF<T, N, LENGTH>
where
    Self:
        Alphas + Field + Copy + ApplyMask<T, Output = Self> + for<'a> Mul<&'a Self, Output = Self>,
    u8: ToMask<T>,
{
    fn byte_combine(x: &[Self; 8]) -> Self {
        x.iter()
            .skip(1)
            .zip(Self::ALPHA)
            .fold(x[0], |sum, (xi, alphai)| sum + (alphai * xi))
    }

    fn byte_combine_slice(x: &[Self]) -> Self {
        debug_assert_eq!(x.len(), 8);
        let (x0, x) = x.split_at(1);
        x.iter()
            .zip(Self::ALPHA)
            .fold(x0[0], |sum, (xi, alphai)| sum + (alphai * xi))
    }

    fn byte_combine_bits(x: u8) -> Self {
        Self::ALPHA.iter().enumerate().fold(
            Self::ONE.apply_mask(x.to_mask_bit(0)),
            |sum, (index, alpha)| sum + alpha.apply_mask(x.to_mask_bit(index + 1)),
        )
    }
}

// generic implementations of Add and AddAssign

impl<T, const N: usize, const LENGTH: usize> Add for BigGF<T, N, LENGTH>
where
    T: BitXor<Output = T> + Copy,
{
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        Self(array::from_fn(|idx| self.0[idx] ^ rhs.0[idx]))
    }
}

impl<T, const N: usize, const LENGTH: usize> Add<&Self> for BigGF<T, N, LENGTH>
where
    T: BitXor<Output = T> + Copy,
{
    type Output = Self;

    #[inline]
    fn add(self, rhs: &Self) -> Self::Output {
        Self(array::from_fn(|idx| self.0[idx] ^ rhs.0[idx]))
    }
}

impl<T, const N: usize, const LENGTH: usize> Add<Self> for &BigGF<T, N, LENGTH>
where
    T: BitXor<Output = T> + Copy,
{
    type Output = BigGF<T, N, LENGTH>;

    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        BigGF(array::from_fn(|idx| self.0[idx] ^ rhs.0[idx]))
    }
}

impl<T, const N: usize, const LENGTH: usize> AddAssign for BigGF<T, N, LENGTH>
where
    T: BitXorAssign<T> + Copy,
{
    #[inline]
    #[allow(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: Self) {
        for idx in 0..N {
            self.0[idx] ^= rhs.0[idx];
        }
    }
}

impl<T, const N: usize, const LENGTH: usize> AddAssign<&Self> for BigGF<T, N, LENGTH>
where
    T: BitXorAssign<T> + Copy,
{
    #[inline]
    #[allow(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: &Self) {
        for idx in 0..N {
            self.0[idx] ^= rhs.0[idx];
        }
    }
}

// generic implementations of Sub and SubAssign

impl<T, const N: usize, const LENGTH: usize> Sub for BigGF<T, N, LENGTH>
where
    Self: Add<Output = Self>,
{
    type Output = Self;

    #[inline]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: Self) -> Self::Output {
        self + rhs
    }
}

impl<T, const N: usize, const LENGTH: usize> Sub<&Self> for BigGF<T, N, LENGTH>
where
    Self: for<'a> Add<&'a Self, Output = Self>,
{
    type Output = Self;

    #[inline]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: &Self) -> Self::Output {
        self + rhs
    }
}

impl<T, const N: usize, const LENGTH: usize> SubAssign for BigGF<T, N, LENGTH>
where
    Self: AddAssign,
{
    #[inline]
    #[allow(clippy::suspicious_op_assign_impl)]
    fn sub_assign(&mut self, rhs: Self) {
        *self += rhs;
    }
}

impl<T, const N: usize, const LENGTH: usize> SubAssign<&Self> for BigGF<T, N, LENGTH>
where
    Self: for<'a> AddAssign<&'a Self>,
{
    #[inline]
    #[allow(clippy::suspicious_op_assign_impl)]
    fn sub_assign(&mut self, rhs: &Self) {
        *self += rhs;
    }
}

/// Generic bitwise implementation of GF multiplication
#[cfg(any(test, not(target_arch = "x86_64")))]
fn gf_mul_bitwise<
    T,
    const N_L: usize,
    const N_R: usize,
    const LENGTH_L: usize,
    const LENGTH_R: usize,
>(
    mut lhs: BigGF<T, N_L, LENGTH_L>,
    rhs: &BigGF<T, N_R, LENGTH_R>,
) -> BigGF<T, N_L, LENGTH_L>
where
    T: BitAnd<Output = T>,
    T: BitXorAssign,
    BigGF<T, N_L, LENGTH_L>: Modulus<T>,
    BigGF<T, N_L, LENGTH_L>: ToMask<T>,
    BigGF<T, N_L, LENGTH_L>: ApplyMask<T, Output = BigGF<T, N_L, LENGTH_L>>,
    BigGF<T, N_L, LENGTH_L>: AddAssign,
    BigGF<T, N_L, LENGTH_L>: ShiftLeft1<Output = BigGF<T, N_L, LENGTH_L>>,
    BigGF<T, N_R, LENGTH_R>: ToMask<T>,
{
    let mut result = lhs.copy_apply_mask(rhs.to_mask_bit(0));
    for idx in 1..LENGTH_R {
        let mask = lhs.to_mask();
        lhs = lhs.shift_left_1();
        lhs.0[0] ^= mask & BigGF::<T, N_L, LENGTH_L>::MODULUS;

        result += lhs.copy_apply_mask(rhs.to_mask_bit(idx));
    }
    result
}

/// Multiply a field element by a 64-bit polynomial in place.
#[cfg(target_arch = "x86_64")]
#[inline]
fn gf_mul_u64<const N: usize, const LENGTH: usize>(lhs: &mut BigGF<u128, N, LENGTH>, rhs: u64)
where
    BigGF<u128, N, LENGTH>: Modulus<u128>,
{
    let mut carry = 0;
    for word in &mut lhs.0[..LENGTH / 128] {
        let low = u128_clmul_64(*word as u64, rhs);
        let high = u128_clmul_64((*word >> 64) as u64, rhs);
        *word = low ^ (high << 64) ^ carry;
        carry = high >> 64;
    }

    if !LENGTH.is_multiple_of(128) {
        let word = &mut lhs.0[N - 1];
        let product = u128_clmul_64(*word as u64, rhs);
        *word = (product ^ carry) & U128_LOWER_MASK;
        carry = product >> 64;
    }

    // Fold the at most 63 overflow bits with the low terms of the modulus.
    // The largest such term is x^19, so the fold fits in the first word.
    let mut modulus = BigGF::<u128, N, LENGTH>::MODULUS;
    while modulus != 0 {
        lhs.0[0] ^= carry << modulus.trailing_zeros();
        modulus &= modulus - 1;
    }
}

/// Square a 64-bit binary polynomial by inserting a zero between its bits.
#[cfg(target_arch = "x86_64")]
#[inline]
fn square_u64(value: u64) -> u128 {
    let mut bits = u128::from(value);
    bits = (bits | (bits << 32)) & 0x0000_0000_ffff_ffff_0000_0000_ffff_ffff;
    bits = (bits | (bits << 16)) & 0x0000_ffff_0000_ffff_0000_ffff_0000_ffff;
    bits = (bits | (bits << 8)) & 0x00ff_00ff_00ff_00ff_00ff_00ff_00ff_00ff;
    bits = (bits | (bits << 4)) & 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f;
    bits = (bits | (bits << 2)) & 0x3333_3333_3333_3333_3333_3333_3333_3333;
    (bits | (bits << 1)) & 0x5555_5555_5555_5555_5555_5555_5555_5555
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn gf_square<const N: usize, const LENGTH: usize>(
    value: BigGF<u128, N, LENGTH>,
) -> BigGF<u128, N, LENGTH>
where
    BigGF<u128, N, LENGTH>: Modulus<u128> + ClearHighBits,
{
    let squared = value
        .0
        .map(|word| [square_u64(word as u64), square_u64((word >> 64) as u64)]);
    let words = squared.as_flattened();
    let low = array::from_fn(|i| words[i]);
    let high = if LENGTH.is_multiple_of(128) {
        array::from_fn(|i| words[N + i])
    } else {
        // The field boundary is halfway through a word. The upper half of
        // the last high word is padding, as in the original field element.
        array::from_fn(|i| {
            let next_word = if i + 1 == N { 0 } else { words[N + i] };
            allignr_8bytes(next_word, words[N + i - 1])
        })
    };
    gf_reduce(low, high)
}

/// Reduce a polynomial split at bit `LENGTH`.
#[cfg(target_arch = "x86_64")]
#[inline]
fn gf_reduce<const N: usize, const LENGTH: usize>(
    low: [u128; N],
    mut high: [u128; N],
) -> BigGF<u128, N, LENGTH>
where
    BigGF<u128, N, LENGTH>: Modulus<u128> + ClearHighBits,
{
    // Fold with the low terms of the modulus, as in the two-stage reduction
    // at <https://www.intel.com/content/dam/develop/external/us/en/documents/clmul-wp-rev-2-02-2014-04-20.pdf>, pp. 16–17.
    // The low terms have degree at most 19, so folding the overflow first
    // lets the adjusted high half be folded without overflowing again.

    // fold high half overflow first
    let top_bits = (LENGTH - 1) % 128 + 1;
    let nonconstant_terms = BigGF::<u128, N, LENGTH>::MODULUS & !1;
    let mut overflow = 0;
    let mut terms = nonconstant_terms;
    while terms != 0 {
        overflow ^= high[N - 1] >> (top_bits - terms.trailing_zeros() as usize);
        terms &= terms - 1;
    }
    high[0] ^= overflow;

    // fold high half without overflow
    BigGF(array::from_fn(|i| {
        let current = high[i];
        let previous = if i == 0 { 0 } else { high[i - 1] };
        let mut result = low[i] ^ current;
        let mut terms = nonconstant_terms;
        while terms != 0 {
            let shift = terms.trailing_zeros();
            result ^= (current << shift) ^ (previous >> (128 - shift));
            terms &= terms - 1;
        }
        result
    }))
    .clear_high_bits()
}

// generic implementation of Neg

impl<T, const N: usize, const LENGTH: usize> Neg for BigGF<T, N, LENGTH> {
    type Output = Self;

    #[inline]
    fn neg(self) -> Self::Output {
        self
    }
}

// generic implementations of Mul and MulAssign

/// Modulus of a binary Galois field
pub(crate) trait Modulus<T> {
    const MODULUS: T;
}

/// Convert a bit into a mask, that is a 0 bit is converted into an all-0 value
/// and 1 bit is converted into an all-1 value.
trait ToMask<T> {
    /// Turn the most signficant bit into a mask
    fn to_mask(&self) -> T;
    /// Turn the specified bit into a mask
    fn to_mask_bit(&self, bit: usize) -> T;
}

/// Apply mask generated by [`ToMask`] to a binary field
trait ApplyMask<T> {
    /// Output type of the masking operation
    type Output;

    /// Apply a mask to the current value
    fn apply_mask(self, mask: T) -> Self::Output;
    /// Apply a mask to the current value without modifying it
    fn copy_apply_mask(&self, mask: T) -> Self::Output;
}

impl<T, const N: usize, const LENGTH: usize> ApplyMask<T> for BigGF<T, N, LENGTH>
where
    T: BitAndAssign + BitAnd<Output = T> + Copy,
{
    type Output = Self;

    fn apply_mask(mut self, mask: T) -> Self::Output {
        for buf in self.0.iter_mut().take(N) {
            *buf &= mask;
        }
        self
    }

    fn copy_apply_mask(&self, mask: T) -> Self::Output {
        Self(array::from_fn(|idx| self.0[idx] & mask))
    }
}

/// Shift the element of binary field left by `1`
trait ShiftLeft1 {
    /// Output type of the shifting operation
    type Output;

    /// Shift to the left by `1`
    fn shift_left_1(self) -> Self::Output;
}

/// Clear bits that are larger than the field size
trait ClearHighBits: Sized {
    fn clear_high_bits(self) -> Self;
}

impl<T, const N: usize, const LENGTH: usize> ShiftLeft1 for BigGF<T, N, LENGTH>
where
    Self: ClearHighBits,
    T: Shl<usize, Output = T> + Shr<usize, Output = T> + BitOr<Output = T> + Copy,
{
    type Output = Self;

    fn shift_left_1(mut self) -> Self::Output {
        for idx in (1..N).rev() {
            self.0[idx] = (self.0[idx] << 1) | (self.0[idx - 1] >> (mem::size_of::<T>() * 8 - 1));
        }
        self.0[0] = self.0[0] << 1;
        self.clear_high_bits()
    }
}

impl<T, const N: usize, const LENGTH: usize> Mul<Self> for &BigGF<T, N, LENGTH>
where
    BigGF<T, N, LENGTH>: Mul<Self, Output = BigGF<T, N, LENGTH>>,
    BigGF<T, N, LENGTH>: Copy,
{
    type Output = BigGF<T, N, LENGTH>;

    fn mul(self, rhs: Self) -> Self::Output {
        *self * rhs
    }
}

impl<T, const N: usize, const LENGTH: usize> Mul<Self> for BigGF<T, N, LENGTH>
where
    Self: Modulus<T>,
    Self: ToMask<T>,
    Self: ApplyMask<T, Output = Self>,
    Self: AddAssign,
    Self: ShiftLeft1<Output = Self>,
    Self: ExtensionField,
    T: BitAnd<Output = T>,
    T: BitXorAssign,
{
    type Output = Self;

    fn mul(mut self, rhs: Self) -> Self::Output {
        let mut result = self.copy_apply_mask(rhs.to_mask_bit(0));
        for idx in 1..LENGTH {
            let mask = self.to_mask();
            self = self.shift_left_1();
            self.0[0] ^= mask & Self::MODULUS;

            result += self.copy_apply_mask(rhs.to_mask_bit(idx));
        }
        result
    }
}

impl<T, const N: usize, const LENGTH: usize> Mul<u8> for BigGF<T, N, LENGTH>
where
    Self: ApplyMask<T, Output = Self>,
    u8: ToMask<T>,
{
    type Output = Self;

    fn mul(self, rhs: u8) -> Self::Output {
        self.apply_mask(rhs.to_mask_bit(0))
    }
}

impl<T, const N: usize, const LENGTH: usize> Mul<GF64> for BigGF<T, N, LENGTH>
where
    Self: MulAssign<u64>,
{
    type Output = Self;

    #[inline]
    fn mul(mut self, rhs: GF64) -> Self::Output {
        self *= u64::from(rhs);
        self
    }
}

impl<T, const N: usize, const LENGTH: usize> Mul<GF64> for &BigGF<T, N, LENGTH>
where
    BigGF<T, N, LENGTH>: Mul<GF64, Output = BigGF<T, N, LENGTH>>,
    BigGF<T, N, LENGTH>: Copy,
{
    type Output = BigGF<T, N, LENGTH>;

    fn mul(self, rhs: GF64) -> Self::Output {
        *self * rhs
    }
}

impl<const N: usize, const LENGTH: usize> MulAssign<u64> for BigGF<u128, N, LENGTH>
where
    Self: Modulus<u128> + ClearHighBits,
{
    #[inline]
    fn mul_assign(&mut self, rhs: u64) {
        #[cfg(target_arch = "x86_64")]
        gf_mul_u64(self, rhs);
        #[cfg(not(target_arch = "x86_64"))]
        {
            *self = gf_mul_bitwise(*self, &BigGF::<u128, 1, 64>([u128::from(rhs)]));
        }
    }
}

// generic implementation of Square

impl<const N: usize, const LENGTH: usize> Square for BigGF<u128, N, LENGTH>
where
    Self: Modulus<u128> + ClearHighBits,
{
    type Output = Self;

    #[inline]
    fn square(self) -> Self::Output {
        #[cfg(target_arch = "x86_64")]
        let result = gf_square(self);
        #[cfg(not(target_arch = "x86_64"))]
        let result = gf_mul_bitwise(self, &self);
        result
    }
}

// implementations for u128 based field implementations

impl<const N: usize, const LENGTH: usize> ToMask<u128> for BigGF<u128, N, LENGTH> {
    fn to_mask(&self) -> u128 {
        let array_index = (LENGTH - 1) / (mem::size_of::<u128>() * 8);
        let value_index = (LENGTH - 1) % (mem::size_of::<u128>() * 8);

        (-Wrapping((self.0[array_index] >> value_index) & 1)).0
    }

    fn to_mask_bit(&self, bit: usize) -> u128 {
        let array_index = bit / (mem::size_of::<u128>() * 8);
        let value_index = bit % (mem::size_of::<u128>() * 8);

        (-Wrapping((self.0[array_index] >> value_index) & 1)).0
    }
}

impl ToMask<u128> for u8 {
    fn to_mask(&self) -> u128 {
        self.to_mask_bit(0)
    }

    fn to_mask_bit(&self, bit: usize) -> u128 {
        (-Wrapping(((*self >> bit) & 1) as u128)).0
    }
}

// u128-based GF128, GF192, and GF256

impl Modulus<u128> for BigGF<u128, 1, 128> {
    const MODULUS: u128 = 0b10000111u128;
}

impl ClearHighBits for BigGF<u128, 1, 128> {
    #[inline]
    fn clear_high_bits(self) -> Self {
        self
    }
}

/// Multiplies two 128-bit polynomials 'x', 'y' over the finite field GF(2). Stores the result in 'x'.
#[cfg(target_arch = "x86_64")]
fn gf128_mul(x: &mut u128, y: u128) {
    let [lo, hi] = karatsuba_mul_128(*x, y);
    *x = gf_reduce::<1, 128>([lo], [hi]).0[0];
}

impl Mul for GF128 {
    type Output = Self;

    fn mul(mut self, rhs: Self) -> Self::Output {
        self *= rhs;
        self
    }
}

impl Mul<&Self> for GF128 {
    type Output = Self;

    fn mul(mut self, rhs: &Self) -> Self::Output {
        self *= rhs;
        self
    }
}

impl MulAssign for GF128 {
    fn mul_assign(&mut self, rhs: Self) {
        *self *= &rhs;
    }
}

impl MulAssign<&Self> for GF128 {
    fn mul_assign(&mut self, rhs: &Self) {
        #[cfg(target_arch = "x86_64")]
        gf128_mul(&mut self.0[0], rhs.0[0]);
        #[cfg(not(target_arch = "x86_64"))]
        {
            *self = gf_mul_bitwise(*self, rhs);
        }
    }
}

impl Field for BigGF<u128, 1, 128> {
    const ZERO: Self = Self([0]);
    const ONE: Self = Self([1]);

    type Length = U16;

    fn as_bytes(&self) -> Array<u8, Self::Length> {
        Array(self.0[0].to_le_bytes())
    }
}

impl ByteCombineConstants for BigGF<u128, 1, 128> {
    const BYTE_COMBINE_2: Self = Self::ALPHA[0];
}

impl From<&[u8]> for BigGF<u128, 1, 128> {
    fn from(value: &[u8]) -> Self {
        debug_assert_eq!(value.len(), 16);
        let mut array = [0u8; 16];
        array.copy_from_slice(&value[..16]);
        Self([u128::from_le_bytes(array)])
    }
}

impl BigGaloisField for BigGF<u128, 1, 128> {}

#[cfg(test)]
impl serde::Serialize for BigGF<u128, 1, 128> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.0[0].to_le_bytes().serialize(serializer)
    }
}

#[cfg(test)]
impl<'de> serde::Deserialize<'de> for BigGF<u128, 1, 128> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        <[u8; 16]>::deserialize(deserializer).map(|buffer| Self::from(buffer.as_slice()))
    }
}

/// Type representing binary Galois field of size `2^128`
pub type GF128 = BigGF<u128, 1, 128>;

impl BaseField for GF128 {
    type ExtenionField = GF384;
}

#[cfg(test)]
impl Distribution<GF128> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> GF128 {
        BigGF([self.sample(rng)])
    }
}

impl Modulus<u128> for BigGF<u128, 2, 192> {
    const MODULUS: u128 = 0b10000111u128;
}

impl ClearHighBits for BigGF<u128, 2, 192> {
    #[inline]
    fn clear_high_bits(mut self) -> Self {
        self.0[1] &= u64::MAX as u128;
        self
    }
}

/// Type representing binary Galois field of size `2^192`
pub type GF192 = BigGF<u128, 2, 192>;

impl BaseField for GF192 {
    type ExtenionField = GF576;
}

/// Computes the unreduced product of two 192-bit binary polynomials.
#[cfg(target_arch = "x86_64")]
#[inline]
fn karatsuba_mul_192(x: &[u128; 2], y: &[u128; 2]) -> [u128; 3] {
    let xlow_ylow = u128_clmul_ll(x[0], y[0]);
    let xhigh_yhigh = u128_clmul_ll(x[1], y[1]);

    let x1_cat_y0_plus_y2 = allignr_8bytes(y[0] ^ y[1], x[0]);
    let xsum = x[0] ^ x[1] ^ x1_cat_y0_plus_y2; // Result in low.
    let ysum = y[0] ^ x1_cat_y0_plus_y2; // Result in high.
    let xsum_ysum = u128_clmul_lh(xsum, ysum);

    let xa = x[0] ^ (x[1] ^ (x[1] & U128_LOWER_MASK) << 64);
    let ya = y[0] ^ (y[1] ^ (y[1] & U128_LOWER_MASK) << 64);

    let karatsuba_out = karatsuba_mul_128_uninterpolated_other_sum(xa, ya, x[0], y[0]);
    let xya0 = karatsuba_out[0] ^ karatsuba_out[2];
    let xya1 = karatsuba_out[0] ^ karatsuba_out[1];

    let xya0_plus_xsum_ysum = xya0 ^ xsum_ysum;
    combine_poly128s_5(&[
        xlow_ylow,
        xya0_plus_xsum_ysum ^ xhigh_yhigh,
        xya0_plus_xsum_ysum ^ xya1,
        xlow_ylow ^ xsum_ysum ^ xya1,
        xhigh_yhigh,
    ])
}

/// Multiplies two 192-bit polynomials 'x', 'y' over the finite field GF(2). Stores the result in 'x'.
#[cfg(target_arch = "x86_64")]
fn gf192_mul(x: &mut [u128; 2], y: &[u128; 2]) {
    let [word0, word1, word2] = karatsuba_mul_192(x, y);
    *x = gf_reduce::<2, 192>([word0, word1], [allignr_8bytes(word2, word1), word2 >> 64]).0;
}

impl Mul for GF192 {
    type Output = Self;

    fn mul(mut self, rhs: Self) -> Self::Output {
        self *= rhs;
        self
    }
}

impl Mul<&Self> for GF192 {
    type Output = Self;

    fn mul(mut self, rhs: &Self) -> Self::Output {
        self *= rhs;
        self
    }
}

impl MulAssign for GF192 {
    fn mul_assign(&mut self, rhs: Self) {
        *self *= &rhs;
    }
}

impl MulAssign<&Self> for GF192 {
    fn mul_assign(&mut self, rhs: &Self) {
        #[cfg(target_arch = "x86_64")]
        gf192_mul(&mut self.0, &rhs.0);
        #[cfg(not(target_arch = "x86_64"))]
        {
            *self = gf_mul_bitwise(*self, rhs);
        }
    }
}

impl Field for BigGF<u128, 2, 192> {
    const ZERO: Self = Self([0, 0]);
    const ONE: Self = Self([1, 0]);

    type Length = U24;

    fn as_bytes(&self) -> Array<u8, Self::Length> {
        let mut ret = Array::default();
        ret[..16].copy_from_slice(&self.0[0].to_le_bytes());
        ret[16..].copy_from_slice(&self.0[1].to_le_bytes()[..8]);
        ret
    }
}

impl BigGaloisField for BigGF<u128, 2, 192> {}

impl From<&[u8]> for BigGF<u128, 2, 192> {
    fn from(value: &[u8]) -> Self {
        debug_assert_eq!(value.len(), 24);
        let mut array_1 = [0u8; 16];
        array_1.copy_from_slice(&value[..16]);
        let mut array_2 = [0u8; 16];
        array_2[..8].copy_from_slice(&value[16..24]);
        Self([u128::from_le_bytes(array_1), u128::from_le_bytes(array_2)])
    }
}

#[cfg(test)]
impl serde::Serialize for BigGF<u128, 2, 192> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut buffer = [0u8; 24];
        buffer[..16].copy_from_slice(&self.0[0].to_le_bytes());
        buffer[16..].copy_from_slice(&self.0[1].to_le_bytes()[..8]);
        buffer.serialize(serializer)
    }
}

#[cfg(test)]
impl<'de> serde::Deserialize<'de> for BigGF<u128, 2, 192> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        <[u8; 24]>::deserialize(deserializer).map(|buffer| Self::from(buffer.as_slice()))
    }
}

/// Type representing binary Galois field of size `2^256`
pub type GF256 = BigGF<u128, 2, 256>;

impl BaseField for GF256 {
    type ExtenionField = GF768;
}

#[cfg(test)]
impl Distribution<GF192> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> GF192 {
        BigGF([self.sample(rng), rng.next_u64() as u128])
    }
}

/// Computes the unreduced product of two 256-bit binary polynomials.
#[cfg(target_arch = "x86_64")]
#[inline]
fn karatsuba_mul_256(x: &[u128; 2], y: &[u128; 2]) -> [u128; 4] {
    let x0y0 = karatsuba_mul_128_uncombined(x[0], y[0]);
    let x1y1 = karatsuba_mul_128_uncombined(x[1], y[1]);
    let xsum_ysum = karatsuba_mul_128_uncombined(x[0] ^ x[1], y[0] ^ y[1]);

    // Combine the result into a single poly of degree 510
    let x0y0_2_plus_x1y1_0 = x0y0[2] ^ x1y1[0];
    combine_poly128s_7(&[
        x0y0[0],
        x0y0[1],
        xsum_ysum[0] ^ x0y0[0] ^ x0y0_2_plus_x1y1_0,
        xsum_ysum[1] ^ x0y0[1] ^ x1y1[1],
        xsum_ysum[2] ^ x1y1[2] ^ x0y0_2_plus_x1y1_0,
        x1y1[1],
        x1y1[2],
    ])
}

/// Multiplies two polynomials 'x' and 'y' in the finite field GF256, storing the result in x.
#[cfg(target_arch = "x86_64")]
fn gf256_mul(x: &mut [u128; 2], y: &[u128; 2]) {
    let [word0, word1, word2, word3] = karatsuba_mul_256(x, y);
    *x = gf_reduce::<2, 256>([word0, word1], [word2, word3]).0;
}

impl Mul for GF256 {
    type Output = Self;

    fn mul(mut self, rhs: Self) -> Self::Output {
        self *= rhs;
        self
    }
}

impl Mul<&Self> for GF256 {
    type Output = Self;

    fn mul(mut self, rhs: &Self) -> Self::Output {
        self *= rhs;
        self
    }
}

impl MulAssign for GF256 {
    fn mul_assign(&mut self, rhs: Self) {
        *self *= &rhs;
    }
}

impl MulAssign<&Self> for GF256 {
    fn mul_assign(&mut self, rhs: &Self) {
        #[cfg(target_arch = "x86_64")]
        gf256_mul(&mut self.0, &rhs.0);
        #[cfg(not(target_arch = "x86_64"))]
        {
            *self = gf_mul_bitwise(*self, rhs);
        }
    }
}

impl Modulus<u128> for BigGF<u128, 2, 256> {
    const MODULUS: u128 = 0b10000100101u128;
}

impl ClearHighBits for BigGF<u128, 2, 256> {
    #[inline]
    fn clear_high_bits(self) -> Self {
        self
    }
}

impl Field for BigGF<u128, 2, 256> {
    const ZERO: Self = Self([0, 0]);
    const ONE: Self = Self([1, 0]);

    type Length = U32;

    fn as_bytes(&self) -> Array<u8, Self::Length> {
        let mut ret = Array::default();
        ret[..16].copy_from_slice(&self.0[0].to_le_bytes());
        ret[16..].copy_from_slice(&self.0[1].to_le_bytes());
        ret
    }
}

impl From<&[u8]> for BigGF<u128, 2, 256> {
    fn from(value: &[u8]) -> Self {
        debug_assert_eq!(value.len(), 32);
        Self(array::from_fn(|idx| {
            let mut array = [0u8; 16];
            array.copy_from_slice(&value[idx * 16..(idx + 1) * 16]);
            u128::from_le_bytes(array)
        }))
    }
}

impl BigGaloisField for BigGF<u128, 2, 256> {}

#[cfg(test)]
impl serde::Serialize for BigGF<u128, 2, 256> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut buffer = [0u8; 32];
        buffer[..16].copy_from_slice(&self.0[0].to_le_bytes());
        buffer[16..].copy_from_slice(&self.0[1].to_le_bytes());
        buffer.serialize(serializer)
    }
}

#[cfg(test)]
impl<'de> serde::Deserialize<'de> for BigGF<u128, 2, 256> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        <[u8; 32]>::deserialize(deserializer).map(|buffer| Self::from(buffer.as_slice()))
    }
}

#[cfg(test)]
impl Distribution<GF256> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> GF256 {
        BigGF([self.sample(rng), self.sample(rng)])
    }
}

/// Type representing binary Galois field of size `2^384`
pub type GF384 = BigGF<u128, 3, 384>;

impl Modulus<u128> for GF384 {
    const MODULUS: u128 = 0b1000000001101u128;
}

impl ClearHighBits for GF384 {
    #[inline]
    fn clear_high_bits(self) -> Self {
        self
    }
}

impl ExtensionField for GF384 {
    type Length = U48;

    type BaseField = GF128;

    fn as_bytes(&self) -> Array<u8, Self::Length> {
        let mut ret = Array::default();
        ret[..16].copy_from_slice(&self.0[0].to_le_bytes());
        ret[16..32].copy_from_slice(&self.0[1].to_le_bytes());
        ret[32..].copy_from_slice(&self.0[2].to_le_bytes());
        ret
    }
}

impl From<&[u8]> for GF384 {
    fn from(value: &[u8]) -> Self {
        Self(array::from_fn(|idx| {
            let mut array = [0u8; 16];
            if idx * 16 < value.len() {
                array.copy_from_slice(&value[idx * 16..(idx + 1) * 16]);
            }
            u128::from_le_bytes(array)
        }))
    }
}

impl Mul<GF128> for GF384 {
    type Output = Self;
    fn mul(self, rhs: GF128) -> Self::Output {
        Mul::mul(self, &rhs)
    }
}

impl Mul<&GF128> for GF384 {
    type Output = Self;
    fn mul(self, rhs: &GF128) -> Self::Output {
        #[cfg(target_arch = "x86_64")]
        {
            gf384_mul_gf128(self, rhs)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            gf_mul_bitwise(self, rhs)
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn gf384_mul_gf128(lhs: GF384, rhs: &GF128) -> GF384 {
    let [a, b, c] = lhs.0;
    let [lo0, lo1] = karatsuba_mul_128(a, rhs.0[0]);
    let [mid0, mid1] = karatsuba_mul_128(b, rhs.0[0]);
    let [hi0, hi1] = karatsuba_mul_128(c, rhs.0[0]);

    // Fold bits above degree 383 with x^12 + x^3 + x^2 + 1.
    let fold0 = hi1 ^ (hi1 << 2) ^ (hi1 << 3) ^ (hi1 << 12);
    let fold1 = (hi1 >> 126) ^ (hi1 >> 125) ^ (hi1 >> 116);
    BigGF([lo0 ^ fold0, lo1 ^ mid0 ^ fold1, mid1 ^ hi0])
}

#[cfg(test)]
impl Distribution<GF384> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> GF384 {
        BigGF([self.sample(rng), self.sample(rng), self.sample(rng)])
    }
}

/// Type representing binary Galois field of size `2^576`
pub type GF576 = BigGF<u128, 5, 576>;

impl Modulus<u128> for GF576 {
    const MODULUS: u128 = 0b10000000011001u128;
}

impl ClearHighBits for GF576 {
    #[inline]
    fn clear_high_bits(mut self) -> Self {
        self.0[4] &= u64::MAX as u128;
        self
    }
}

impl ExtensionField for GF576 {
    type Length = U72;

    type BaseField = GF192;

    fn as_bytes(&self) -> Array<u8, Self::Length> {
        let mut ret = Array::default();
        ret[..16].copy_from_slice(&self.0[0].to_le_bytes());
        ret[16..32].copy_from_slice(&self.0[1].to_le_bytes());
        ret[32..48].copy_from_slice(&self.0[2].to_le_bytes());
        ret[48..64].copy_from_slice(&self.0[3].to_le_bytes());
        ret[64..].copy_from_slice(&self.0[4].to_le_bytes()[..8]);
        ret
    }
}

impl Mul<GF192> for GF576 {
    type Output = Self;
    fn mul(self, rhs: GF192) -> Self::Output {
        Mul::mul(self, &rhs)
    }
}

impl Mul<&GF192> for GF576 {
    type Output = Self;
    fn mul(self, rhs: &GF192) -> Self::Output {
        #[cfg(target_arch = "x86_64")]
        {
            gf576_mul_gf192(self, rhs)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            gf_mul_bitwise(self, rhs)
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn gf576_mul_gf192(lhs: GF576, rhs: &GF192) -> GF576 {
    let [a, b, c, d, e] = lhs.0;
    let [lo0, lo1, lo2] = karatsuba_mul_192(&[a, b & U128_LOWER_MASK], &rhs.0);
    let [mid0, mid1, mid2] = karatsuba_mul_192(&[allignr_8bytes(c, b), c >> 64], &rhs.0);
    let [hi0, hi1, hi2] = karatsuba_mul_192(&[d, e & U128_LOWER_MASK], &rhs.0);

    // Bit 576 splits the fifth word into low and high halves.
    let word4 = (mid2 >> 64) ^ hi1;
    let high0 = allignr_8bytes(hi2, word4);
    let high1 = hi2 >> 64;

    // Fold the high part with x^13 + x^4 + x^3 + 1.
    let fold0 = high0 ^ (high0 << 3) ^ (high0 << 4) ^ (high0 << 13);
    let fold1 = high1
        ^ (high1 << 3)
        ^ (high1 << 4)
        ^ (high1 << 13)
        ^ (high0 >> 125)
        ^ (high0 >> 124)
        ^ (high0 >> 115);

    // The middle product starts at bit 192, halfway through the second word.
    BigGF([
        lo0 ^ fold0,
        lo1 ^ (mid0 << 64) ^ fold1,
        lo2 ^ allignr_8bytes(mid1, mid0),
        (mid1 >> 64) ^ (mid2 << 64) ^ hi0,
        word4 & U128_LOWER_MASK,
    ])
}

impl From<&[u8]> for GF576 {
    fn from(value: &[u8]) -> Self {
        let full_blocks = value.len() / 16;
        let partial_block_size = value.len() % 16;
        Self(array::from_fn(|idx| {
            let mut array = [0u8; 16];
            if idx < full_blocks {
                array.copy_from_slice(&value[idx * 16..(idx + 1) * 16]);
            } else if partial_block_size > 0 {
                array[..partial_block_size].copy_from_slice(&value[idx * 16..]);
            }
            u128::from_le_bytes(array)
        }))
    }
}

#[cfg(test)]
impl Distribution<GF576> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> GF576 {
        BigGF([
            self.sample(rng),
            self.sample(rng),
            self.sample(rng),
            self.sample(rng),
            rng.next_u64() as u128,
        ])
    }
}

/// Type representing binary Galois field of size `2^768`
pub type GF768 = BigGF<u128, 6, 768>;

impl Modulus<u128> for GF768 {
    const MODULUS: u128 = 0b10100000000000010001u128;
}

impl ClearHighBits for GF768 {
    #[inline]
    fn clear_high_bits(self) -> Self {
        self
    }
}

impl ExtensionField for GF768 {
    type Length = U96;

    type BaseField = GF256;

    fn as_bytes(&self) -> Array<u8, Self::Length> {
        let mut ret = Array::default();
        for (dst, src) in zip(ret.as_chunks_mut::<16>().0, self.0.as_ref()) {
            dst.copy_from_slice(&src.to_le_bytes());
        }
        ret
    }
}

impl From<&[u8]> for GF768 {
    fn from(value: &[u8]) -> Self {
        Self(array::from_fn(|idx| {
            let mut array = [0u8; 16];
            array.copy_from_slice(&value[idx * 16..(idx + 1) * 16]);
            u128::from_le_bytes(array)
        }))
    }
}

impl Mul<GF256> for GF768 {
    type Output = Self;
    fn mul(self, rhs: GF256) -> Self::Output {
        Mul::mul(self, &rhs)
    }
}

impl Mul<&GF256> for GF768 {
    type Output = Self;
    fn mul(self, rhs: &GF256) -> Self::Output {
        #[cfg(target_arch = "x86_64")]
        {
            gf768_mul_gf256(self, rhs)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            gf_mul_bitwise(self, rhs)
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn gf768_mul_gf256(lhs: GF768, rhs: &GF256) -> GF768 {
    let [a, b, c, d, e, f] = lhs.0;
    let [lo0, lo1, lo2, lo3] = karatsuba_mul_256(&[a, b], &rhs.0);
    let [mid0, mid1, mid2, mid3] = karatsuba_mul_256(&[c, d], &rhs.0);
    let [hi0, hi1, hi2, hi3] = karatsuba_mul_256(&[e, f], &rhs.0);

    // Fold the high part with x^19 + x^17 + x^4 + 1.
    let fold0 = hi2 ^ (hi2 << 4) ^ (hi2 << 17) ^ (hi2 << 19);
    let fold1 =
        hi3 ^ (hi3 << 4) ^ (hi3 << 17) ^ (hi3 << 19) ^ (hi2 >> 124) ^ (hi2 >> 111) ^ (hi2 >> 109);
    let fold2 = (hi3 >> 124) ^ (hi3 >> 111) ^ (hi3 >> 109);

    // The three products start at bits 0, 256, and 512.
    BigGF([
        lo0 ^ fold0,
        lo1 ^ fold1,
        lo2 ^ mid0 ^ fold2,
        lo3 ^ mid1,
        mid2 ^ hi0,
        mid3 ^ hi1,
    ])
}

#[cfg(test)]
impl Distribution<GF768> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> GF768 {
        BigGF([
            self.sample(rng),
            self.sample(rng),
            self.sample(rng),
            self.sample(rng),
            self.sample(rng),
            self.sample(rng),
        ])
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::utils::test::read_test_data;

    use core::fmt::Debug;

    #[cfg(not(feature = "std"))]
    use alloc::{string::String, vec::Vec};

    use serde::Deserialize;

    const RUNS: usize = 10;

    #[cfg(target_arch = "x86_64")]
    #[test]
    #[ignore = "component benchmark; run in release with fixed CPU affinity"]
    fn benchmark_mixed_mul() {
        use nist_pqc_seeded_rng::NistPqcAes256CtrRng;
        use rand::RngExt;
        use rand_core::SeedableRng;
        use std::{format, hint::black_box};

        let mut rng = NistPqcAes256CtrRng::seed_from_u64(1234);
        macro_rules! measure {
            ($lhs:ty, $rhs:ty, $specialized:ident) => {{
                let pairs: [($lhs, $rhs); 16] = array::from_fn(|_| (rng.random(), rng.random()));
                let name = stringify!($lhs * $rhs);

                let mut i = 0;
                crate::bench_util::measure(&format!("{name}/bitwise"), || {
                    let (lhs, rhs) = black_box(&pairs[i]);
                    black_box(gf_mul_bitwise(*lhs, rhs));
                    i = (i + 1) % pairs.len();
                });

                let mut i = 0;
                crate::bench_util::measure(&format!("{name}/karatsuba"), || {
                    let (lhs, rhs) = black_box(&pairs[i]);
                    black_box($specialized(*lhs, rhs));
                    i = (i + 1) % pairs.len();
                });
            }};
        }

        measure!(GF384, GF128, gf384_mul_gf128);
        measure!(GF576, GF192, gf576_mul_gf192);
        measure!(GF768, GF256, gf768_mul_gf256);
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DataMul {
        lambda: usize,
        database: Vec<[String; 3]>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DataByteCombine {
        lambda: usize,
        database: Vec<[String; 9]>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DataByteCombineBit {
        lambda: usize,
        database: Vec<(u8, String)>,
    }

    #[generic_tests::define]
    mod field_ops {
        use super::*;

        use core::iter::zip;

        use hybrid_array::typenum::Unsigned;
        use nist_pqc_seeded_rng::NistPqcAes256CtrRng;
        use rand::RngExt;
        use rand_core::SeedableRng;

        #[test]
        fn from_bit<F: BigGaloisField>() {
            assert_eq!(F::ONE, F::from_bit(1));
            assert_eq!(F::ZERO, F::from_bit(0));
            assert_eq!(F::ONE, F::from_bit(3));
            assert_eq!(F::ZERO, F::from_bit(2));
        }

        #[test]
        fn add<F: BigGaloisField>()
        where
            StandardUniform: Distribution<F>,
        {
            let mut rng = NistPqcAes256CtrRng::seed_from_u64(1234);

            for _ in 0..RUNS {
                let mut random_1: F = rng.random();
                let random_2: F = rng.random();
                let res = random_1 + random_2;

                let res_bytes = res.as_bytes();
                let random_1_bytes = random_1.as_bytes();
                let random_2_bytes = random_2.as_bytes();
                let expected =
                    Array::from_iter(zip(random_1_bytes, random_2_bytes).map(|(a, b)| a ^ b));
                assert_eq!(res_bytes, expected);
                assert_eq!(random_2 + random_1, res);

                let r_random_2 = &random_2;
                let ref_res = random_1 + r_random_2;
                assert_eq!(res, ref_res);

                random_1 += random_2;
                assert_eq!(random_1, res);
            }
        }

        #[test]
        fn mul_64<F: BigGaloisField>()
        where
            StandardUniform: Distribution<F>,
        {
            let mut rng = NistPqcAes256CtrRng::seed_from_u64(1234);

            for _ in 0..RUNS {
                let lhs: F = rng.random();
                let mut rhs = Array::<u8, F::Length>::default();
                rng.fill_bytes(&mut rhs[..8]);

                let rhs_f = F::from(&rhs);
                let rhs_64 = GF64::from(&rhs[..8]);

                assert_eq!(lhs * rhs_64, lhs * rhs_f);
            }
        }

        #[test]
        fn mul_bit<F: BigGaloisField>()
        where
            StandardUniform: Distribution<F>,
        {
            let mut rng = NistPqcAes256CtrRng::seed_from_u64(1234);

            for _ in 0..RUNS {
                let anything: F = rng.random();
                #[allow(clippy::erasing_op)]
                let res = anything * 0u8;
                assert_eq!(res, F::ZERO);
                let res = anything * 1u8;
                assert_eq!(res, anything);

                let anything: F = rng.random();
                let res = anything * F::ZERO;
                assert_eq!(res, F::ZERO);
                let res = anything * F::ONE;
                assert_eq!(res, anything);
            }
        }

        #[test]
        fn byte_combine_constants<F: BigGaloisField>() {
            assert_eq!(F::ZERO, F::byte_combine(&[F::ZERO; 8]));
            assert_eq!(
                F::BYTE_COMBINE_2,
                F::byte_combine(&[
                    F::ZERO,
                    F::ONE,
                    F::ZERO,
                    F::ZERO,
                    F::ZERO,
                    F::ZERO,
                    F::ZERO,
                    F::ZERO
                ])
            );

            assert_eq!(F::ZERO, F::byte_combine_bits(0));
        }

        #[test]
        fn byte_combine_slice<F: BigGaloisField>()
        where
            StandardUniform: Distribution<F>,
        {
            let mut rng = NistPqcAes256CtrRng::seed_from_u64(1234);

            let elements = array::from_fn(|_| rng.random());
            assert_eq!(F::byte_combine(&elements), F::byte_combine_slice(&elements));
        }

        #[test]
        fn byte_conversions<F: BigGaloisField>()
        where
            StandardUniform: Distribution<F>,
        {
            let mut rng = NistPqcAes256CtrRng::seed_from_u64(1234);

            let element = rng.random();
            let bytes = element.as_bytes();
            assert_eq!(element, F::from(&bytes));
            assert_eq!(element, F::from(bytes.as_slice()));
        }

        #[test]
        fn mul<F: BigGaloisField>() {
            let Some(test_data) = read_test_data("LargeFieldMul.json")
                .into_iter()
                .find(|data: &DataMul| data.lambda == <F as Field>::Length::USIZE * 8)
            else {
                return;
            };

            for [lhs, rhs, expected] in test_data.database {
                let mut lhs = F::from(hex::decode(lhs.as_str()).unwrap().as_slice());
                let rhs = F::from(hex::decode(rhs.as_str()).unwrap().as_slice());
                let expected = F::from(hex::decode(expected.as_str()).unwrap().as_slice());
                assert_eq!(lhs * rhs, expected);
                assert_eq!(rhs * lhs, expected);
                lhs *= rhs;
                assert_eq!(lhs, expected);
            }
        }

        #[test]
        pub(super) fn byte_combine<F: BigGaloisField>() {
            let Some(test_data) = read_test_data("LargeFieldByteCombine.json")
                .into_iter()
                .find(|data: &DataByteCombine| data.lambda == <F as Field>::Length::USIZE * 8)
            else {
                return;
            };

            for data in test_data.database {
                let tab = [
                    F::from(hex::decode(&data[0]).unwrap().as_slice()),
                    F::from(hex::decode(&data[1]).unwrap().as_slice()),
                    F::from(hex::decode(&data[2]).unwrap().as_slice()),
                    F::from(hex::decode(&data[3]).unwrap().as_slice()),
                    F::from(hex::decode(&data[4]).unwrap().as_slice()),
                    F::from(hex::decode(&data[5]).unwrap().as_slice()),
                    F::from(hex::decode(&data[6]).unwrap().as_slice()),
                    F::from(hex::decode(&data[7]).unwrap().as_slice()),
                ];
                let result = F::from(hex::decode(&data[8]).unwrap().as_slice());
                assert_eq!(F::byte_combine(&tab), result);
                assert_eq!(F::byte_combine_slice(&tab), result);
            }
        }

        #[test]
        fn square<F: BigGaloisField>()
        where
            StandardUniform: Distribution<F>,
        {
            let mut rng = NistPqcAes256CtrRng::seed_from_u64(1234);

            let element = rng.random();
            assert_eq!(element * element, element.square());
        }

        #[test]
        fn byte_combine_bits<F: BigGaloisField>() {
            let Some(test_data) = read_test_data("LargeFieldByteCombineBits.json")
                .into_iter()
                .find(|data: &DataByteCombineBit| data.lambda == <F as Field>::Length::USIZE * 8)
            else {
                return;
            };

            for (x, data) in test_data.database.into_iter() {
                let result = F::from(hex::decode(&data).unwrap().as_slice());
                assert_eq!(F::byte_combine_bits(x), result);
            }
        }

        #[instantiate_tests(<GF128>)]
        mod gf128 {}

        #[instantiate_tests(<GF192>)]
        mod gf192 {}

        #[instantiate_tests(<GF256>)]
        mod gf256 {}
    }

    #[generic_tests::define]
    mod extended_field_ops {
        use super::*;
        use crate::utils::test::read_test_data;

        use hybrid_array::typenum::Unsigned;
        use nist_pqc_seeded_rng::NistPqcAes256CtrRng;
        use rand::RngExt;
        use rand_core::SeedableRng;

        #[test]
        fn mul<F>()
        where
            F: ExtensionField + Copy,
            <F as ExtensionField>::BaseField: for<'a> From<&'a [u8]>,
        {
            let Some(test_data) = read_test_data("ExtendedFields.json")
                .into_iter()
                .find(|data: &DataMul| data.lambda == F::Length::USIZE * 8)
            else {
                return;
            };

            for [lhs, rhs, res] in test_data.database {
                let lhs = F::from(hex::decode(lhs.as_str()).unwrap().as_slice());
                let rhs = <F::BaseField>::from(hex::decode(rhs.as_str()).unwrap().as_slice());
                let res = F::from(hex::decode(res.as_str()).unwrap().as_slice());
                assert_eq!(lhs * rhs, res);
            }
        }

        #[test]
        fn byte_conversions<F: ExtensionField>()
        where
            StandardUniform: Distribution<F>,
        {
            let mut rng = NistPqcAes256CtrRng::seed_from_u64(1234);

            let element = rng.random();
            let bytes = element.as_bytes();
            assert_eq!(element, F::from(&bytes));
            assert_eq!(element, F::from(bytes.as_slice()));
        }

        #[instantiate_tests(<GF384>)]
        mod gf384 {}

        #[instantiate_tests(<GF576>)]
        mod gf576 {}

        #[instantiate_tests(<GF768>)]
        mod gf768 {}
    }
}

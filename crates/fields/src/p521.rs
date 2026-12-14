//! This module implements the prime field of NIST P-521.

use std::ops::{Add, Mul, Neg, Sub};

use crypto_bigint::{
    ArrayEncoding, NonZero, RandomMod, U576, const_monty_params,
    modular::{ConstMontyForm, ConstMontyParams},
};
use hybrid_array::Array;
use itybity::{BitLength, FromBitIterator, GetBit, Lsb0, Msb0};
use rand::{distr::StandardUniform, prelude::Distribution};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use typenum::{U66, U521 as TU521};

use crate::{Field, FieldError};

const_monty_params!(
    P521Modulus,
    U576,
    "00000000000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "The NIST P-521 base field modulus p = 2^521 - 1."
);

type Fq = ConstMontyForm<P521Modulus, { U576::LIMBS }>;

const MODULUS_NZ: &NonZero<U576> = P521Modulus::PARAMS.modulus().as_nz_ref();

/// A type for holding field elements of NIST P-521.
#[derive(Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Vec<u8>")]
#[serde(try_from = "Vec<u8>")]
pub struct P521(Fq);

opaque_debug::implement!(P521);

impl P521 {
    fn canonical(&self) -> U576 {
        self.0.retrieve()
    }
}

impl PartialOrd for P521 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for P521 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.canonical().cmp(&other.canonical())
    }
}

fn le_bytes_to_uint(bytes: &[u8; 66]) -> U576 {
    let mut padded = [0u8; 72];
    padded[..66].copy_from_slice(bytes);
    U576::from_le_slice(&padded)
}

fn be_bytes_to_uint(bytes: &[u8; 66]) -> U576 {
    let mut padded = [0u8; 72];
    padded[6..].copy_from_slice(bytes);
    U576::from_be_slice(&padded)
}

fn uint_to_le_bytes(value: U576) -> [u8; 66] {
    let bytes: [u8; 72] = value.to_le_byte_array().into();
    let mut out = [0u8; 66];
    out.copy_from_slice(&bytes[..66]);
    out
}

impl From<P521> for [u8; 66] {
    fn from(value: P521) -> Self {
        uint_to_le_bytes(value.canonical())
    }
}

impl TryFrom<[u8; 66]> for P521 {
    type Error = FieldError;

    /// Converts little-endian bytes into a P521 field element.
    fn try_from(value: [u8; 66]) -> Result<Self, Self::Error> {
        let int = le_bytes_to_uint(&value);
        if int >= *P521Modulus::PARAMS.modulus().as_ref() {
            return Err(FieldError(Box::new(P521Error(ErrorRepr::NotCanonical))));
        }
        Ok(P521(Fq::new(&int)))
    }
}

impl TryFrom<Array<u8, U66>> for P521 {
    type Error = FieldError;

    fn try_from(value: Array<u8, U66>) -> Result<Self, Self::Error> {
        let inner: [u8; 66] = value.into();
        P521::try_from(inner)
    }
}

impl TryFrom<Vec<u8>> for P521 {
    type Error = FieldError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let bytes: [u8; 66] = value
            .try_into()
            .map_err(|_| FieldError(Box::new(P521Error(ErrorRepr::InvalidLength))))?;
        P521::try_from(bytes)
    }
}

impl From<P521> for Vec<u8> {
    fn from(value: P521) -> Self {
        value.to_le_bytes()
    }
}

impl Distribution<P521> for StandardUniform {
    fn sample<R: rand::Rng + ?Sized>(&self, rng: &mut R) -> P521 {
        P521(Fq::new(&U576::random_mod_vartime(rng, MODULUS_NZ)))
    }
}

impl Add for P521 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self(self.0 + rhs.0)
    }
}

impl Sub for P521 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Self(self.0 - rhs.0)
    }
}

impl Mul for P521 {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        Self(self.0 * rhs.0)
    }
}

impl Neg for P521 {
    type Output = Self;

    fn neg(self) -> Self::Output {
        Self(self.0.neg())
    }
}

impl Field for P521 {
    type BitSize = TU521;

    type ByteSize = U66;

    fn zero() -> Self {
        P521(Fq::ZERO)
    }

    fn one() -> Self {
        P521(Fq::ONE)
    }

    fn two_pow(rhs: u32) -> Self {
        let mut out = Fq::ONE;
        for _ in 0..rhs {
            out = out.double();
        }
        P521(out)
    }

    fn inverse(self) -> Option<Self> {
        self.0.invert().into_option().map(P521)
    }

    fn square(self) -> Self {
        P521(self.0.square())
    }

    fn to_le_bytes(&self) -> Vec<u8> {
        uint_to_le_bytes(self.canonical()).to_vec()
    }

    fn to_be_bytes(&self) -> Vec<u8> {
        let mut bytes = uint_to_le_bytes(self.canonical());
        bytes.reverse();
        bytes.to_vec()
    }
}

impl BitLength for P521 {
    const BITS: usize = 521;
}

impl GetBit<Lsb0> for P521 {
    fn get_bit(&self, index: usize) -> bool {
        self.canonical().bit_vartime(index as u32)
    }
}

impl GetBit<Msb0> for P521 {
    fn get_bit(&self, index: usize) -> bool {
        self.canonical().bit_vartime((520 - index) as u32)
    }
}

impl FromBitIterator for P521 {
    fn from_lsb0_iter(iter: impl IntoIterator<Item = bool>) -> Self {
        let bytes = <[u8; 66]>::from_lsb0_iter(iter);
        P521(Fq::new(&le_bytes_to_uint(&bytes)))
    }

    fn from_msb0_iter(iter: impl IntoIterator<Item = bool>) -> Self {
        // P-521 is not byte-aligned: left-pad 7 zero bits so the 521 input
        // bits fill the 66-byte big-endian representation exactly.
        let iter = core::iter::repeat_n(false, 7).chain(iter);
        let bytes = <[u8; 66]>::from_msb0_iter(iter);
        P521(Fq::new(&be_bytes_to_uint(&bytes)))
    }
}

/// Errors arising from constructing a P-521 field element from bytes.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct P521Error(ErrorRepr);

#[derive(Debug, Error)]
enum ErrorRepr {
    #[error("byte encoding is not a canonical field element (value ≥ modulus)")]
    NotCanonical,
    #[error("byte encoding must be 66 bytes")]
    InvalidLength,
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_core::{Block, prg::Prg};
    use rand::{RngExt, SeedableRng};

    use crate::tests::{
        test_field_axioms_random, test_field_basic, test_field_bit_ops_lsb0,
        test_field_bit_ops_msb0, test_field_bit_roundtrip, test_field_canonical_bytes,
        test_field_compute_product_repeated, test_field_double_inner_product, test_field_edges,
        test_field_encoding_roundtrip, test_field_inner_product, test_field_ord_matches_canonical,
        test_field_reference_arithmetic, test_field_serde_roundtrip, test_field_square,
    };

    #[test]
    fn test_p521_basic() {
        test_field_basic::<P521>();
    }

    #[test]
    fn test_p521_square() {
        test_field_square::<P521>();
    }

    #[test]
    fn test_p521_axioms_random() {
        test_field_axioms_random::<P521>();
    }

    #[test]
    fn test_p521_inner_product() {
        test_field_inner_product::<P521>();
    }

    #[test]
    fn test_p521_double_inner_product() {
        test_field_double_inner_product::<P521>();
    }

    #[test]
    fn test_p521_compute_product_repeated() {
        test_field_compute_product_repeated::<P521>();
    }

    #[test]
    fn test_p521_bit_ops() {
        test_field_bit_ops_lsb0::<P521>();
        test_field_bit_ops_msb0::<P521>();
    }

    #[test]
    fn test_p521_bit_roundtrip() {
        test_field_bit_roundtrip::<P521>();
    }

    #[test]
    fn test_p521_encoding_roundtrip() {
        test_field_encoding_roundtrip::<P521>();
    }

    #[test]
    fn test_p521_edges() {
        test_field_edges::<P521>();
    }

    #[test]
    fn test_p521_ord_matches_canonical() {
        test_field_ord_matches_canonical::<P521>();
    }

    #[test]
    fn test_p521_serialize() {
        let mut rng = Prg::from_seed(Block::ZERO);

        for _ in 0..32 {
            let a: P521 = rng.random();
            let bytes: [u8; 66] = a.into();
            let b = P521::try_from(bytes).unwrap();
            assert_eq!(a, b);

            let vec_bytes: Vec<u8> = a.into();
            assert_eq!(vec_bytes, bytes.to_vec());
            assert_eq!(P521::try_from(vec_bytes).unwrap(), a);
        }
    }

    #[test]
    fn test_p521_serde_roundtrip() {
        test_field_serde_roundtrip::<P521>();
    }

    #[test]
    fn test_p521_canonical_encoding() {
        let modulus_full: [u8; 72] = P521Modulus::PARAMS
            .modulus()
            .as_ref()
            .to_le_byte_array()
            .into();
        assert!(modulus_full[66..].iter().all(|&b| b == 0));
        let modulus_le: [u8; 66] = modulus_full[..66].try_into().unwrap();
        test_field_canonical_bytes::<P521>(&modulus_le);

        let mut p_minus_one = modulus_le;
        p_minus_one[0] -= 1;
        let max = P521::try_from(p_minus_one).unwrap();
        assert_eq!(max.to_le_bytes(), p_minus_one.to_vec());
        assert_eq!(
            max.to_be_bytes(),
            p_minus_one.iter().rev().copied().collect::<Vec<_>>()
        );
        assert_eq!(Vec::<u8>::from(max), p_minus_one.to_vec());
        assert_eq!(P521::try_from(p_minus_one.to_vec()).unwrap(), max);

        assert!(P521::try_from(modulus_le).is_err());
        assert!(P521::try_from(modulus_le.to_vec()).is_err());
        assert!(P521::try_from(vec![0u8; 65]).is_err());
        assert!(P521::try_from(vec![0u8; 67]).is_err());
        assert!(P521::try_from([0xffu8; 66]).is_err());

        let mut top_bit = [0u8; 66];
        top_bit[65] = 0x01;
        assert_eq!(P521::try_from(top_bit).unwrap(), P521::two_pow(520));
        let mut above_modulus = [0u8; 66];
        above_modulus[65] = 0x02;
        assert!(P521::try_from(above_modulus).is_err());
    }

    #[test]
    fn test_p521_serde_rejects_noncanonical() {
        let modulus_full: [u8; 72] = P521Modulus::PARAMS
            .modulus()
            .as_ref()
            .to_le_byte_array()
            .into();
        let modulus_le: [u8; 66] = modulus_full[..66].try_into().unwrap();
        let bad = bincode::serialize(&modulus_le.to_vec()).unwrap();
        assert!(bincode::deserialize::<P521>(&bad).is_err());

        for len in [65usize, 67] {
            let bad = bincode::serialize(&vec![0u8; len]).unwrap();
            assert!(bincode::deserialize::<P521>(&bad).is_err());
        }

        let mut p_minus_one = modulus_le;
        p_minus_one[0] -= 1;
        let good = bincode::serialize(&p_minus_one.to_vec()).unwrap();
        let decoded: P521 = bincode::deserialize(&good).unwrap();
        assert_eq!(decoded, P521::try_from(p_minus_one).unwrap());
    }

    #[test]
    fn test_p521_reduction() {
        assert_eq!(P521::two_pow(521), P521::one());
        let two = P521::one() + P521::one();
        assert_eq!(P521::two_pow(520) * two, P521::one());
    }

    #[test]
    fn test_p521_reference_arithmetic() {
        let modulus_full: [u8; 72] = P521Modulus::PARAMS
            .modulus()
            .as_ref()
            .to_le_byte_array()
            .into();
        let modulus_le: [u8; 66] = modulus_full[..66].try_into().unwrap();
        test_field_reference_arithmetic::<P521>(&modulus_le);
    }
}

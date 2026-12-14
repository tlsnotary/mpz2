//! This module implements the prime field of P384.

use std::ops::{Add, Mul, Neg, Sub};

use crypto_bigint::{
    ArrayEncoding, NonZero, RandomMod, U384, const_monty_params,
    modular::{ConstMontyForm, ConstMontyParams},
};
use hybrid_array::Array;
use itybity::{BitLength, FromBitIterator, GetBit, Lsb0, Msb0};
use rand::{distr::StandardUniform, prelude::Distribution};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use typenum::{U48, U384 as TU384};

use crate::{Field, FieldError};

const_monty_params!(
    P384Modulus,
    U384,
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    "The P-384 base field modulus p = 2^384 - 2^128 - 2^96 + 2^32 - 1."
);

type Fq = ConstMontyForm<P384Modulus, { U384::LIMBS }>;

const MODULUS_NZ: &NonZero<U384> = P384Modulus::PARAMS.modulus().as_nz_ref();

/// A type for holding field elements of P384.
#[derive(Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Vec<u8>")]
#[serde(try_from = "Vec<u8>")]
pub struct P384(Fq);

opaque_debug::implement!(P384);

impl P384 {
    fn canonical(&self) -> U384 {
        self.0.retrieve()
    }
}

impl PartialOrd for P384 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for P384 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.canonical().cmp(&other.canonical())
    }
}

impl From<P384> for [u8; 48] {
    fn from(value: P384) -> Self {
        value.canonical().to_le_byte_array().into()
    }
}

impl TryFrom<[u8; 48]> for P384 {
    type Error = FieldError;

    /// Converts little-endian bytes into a P384 field element.
    fn try_from(value: [u8; 48]) -> Result<Self, Self::Error> {
        let int = U384::from_le_slice(&value);
        if int >= *P384Modulus::PARAMS.modulus().as_ref() {
            return Err(FieldError(Box::new(P384Error(ErrorRepr::NotCanonical))));
        }
        Ok(P384(Fq::new(&int)))
    }
}

impl TryFrom<Array<u8, U48>> for P384 {
    type Error = FieldError;

    fn try_from(value: Array<u8, U48>) -> Result<Self, Self::Error> {
        let inner: [u8; 48] = value.into();
        P384::try_from(inner)
    }
}

impl TryFrom<Vec<u8>> for P384 {
    type Error = FieldError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let bytes: [u8; 48] = value
            .try_into()
            .map_err(|_| FieldError(Box::new(P384Error(ErrorRepr::InvalidLength))))?;
        P384::try_from(bytes)
    }
}

impl From<P384> for Vec<u8> {
    fn from(value: P384) -> Self {
        value.to_le_bytes()
    }
}

impl Distribution<P384> for StandardUniform {
    fn sample<R: rand::Rng + ?Sized>(&self, rng: &mut R) -> P384 {
        P384(Fq::new(&U384::random_mod_vartime(rng, MODULUS_NZ)))
    }
}

impl Add for P384 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self(self.0 + rhs.0)
    }
}

impl Sub for P384 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Self(self.0 - rhs.0)
    }
}

impl Mul for P384 {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        Self(self.0 * rhs.0)
    }
}

impl Neg for P384 {
    type Output = Self;

    fn neg(self) -> Self::Output {
        Self(self.0.neg())
    }
}

impl Field for P384 {
    type BitSize = TU384;

    type ByteSize = U48;

    fn zero() -> Self {
        P384(Fq::ZERO)
    }

    fn one() -> Self {
        P384(Fq::ONE)
    }

    fn two_pow(rhs: u32) -> Self {
        let mut out = Fq::ONE;
        for _ in 0..rhs {
            out = out.double();
        }
        P384(out)
    }

    fn inverse(self) -> Option<Self> {
        self.0.invert().into_option().map(P384)
    }

    fn square(self) -> Self {
        P384(self.0.square())
    }

    fn to_le_bytes(&self) -> Vec<u8> {
        self.canonical().to_le_bytes().as_ref().to_vec()
    }

    fn to_be_bytes(&self) -> Vec<u8> {
        self.canonical().to_be_bytes().as_ref().to_vec()
    }
}

impl BitLength for P384 {
    const BITS: usize = 384;
}

impl GetBit<Lsb0> for P384 {
    fn get_bit(&self, index: usize) -> bool {
        self.canonical().bit_vartime(index as u32)
    }
}

impl GetBit<Msb0> for P384 {
    fn get_bit(&self, index: usize) -> bool {
        self.canonical().bit_vartime((383 - index) as u32)
    }
}

impl FromBitIterator for P384 {
    fn from_lsb0_iter(iter: impl IntoIterator<Item = bool>) -> Self {
        let bytes = <[u8; 48]>::from_lsb0_iter(iter);
        P384(Fq::new(&U384::from_le_slice(&bytes)))
    }

    fn from_msb0_iter(iter: impl IntoIterator<Item = bool>) -> Self {
        let bytes = <[u8; 48]>::from_msb0_iter(iter);
        P384(Fq::new(&U384::from_be_slice(&bytes)))
    }
}

/// Errors arising from constructing a P-384 field element from bytes.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct P384Error(ErrorRepr);

#[derive(Debug, Error)]
enum ErrorRepr {
    #[error("byte encoding is not a canonical field element (value ≥ modulus)")]
    NotCanonical,
    #[error("byte encoding must be 48 bytes")]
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
    fn test_p384_basic() {
        test_field_basic::<P384>();
    }

    #[test]
    fn test_p384_square() {
        test_field_square::<P384>();
    }

    #[test]
    fn test_p384_axioms_random() {
        test_field_axioms_random::<P384>();
    }

    #[test]
    fn test_p384_inner_product() {
        test_field_inner_product::<P384>();
    }

    #[test]
    fn test_p384_double_inner_product() {
        test_field_double_inner_product::<P384>();
    }

    #[test]
    fn test_p384_compute_product_repeated() {
        test_field_compute_product_repeated::<P384>();
    }

    #[test]
    fn test_p384_bit_ops() {
        test_field_bit_ops_lsb0::<P384>();
        test_field_bit_ops_msb0::<P384>();
    }

    #[test]
    fn test_p384_bit_roundtrip() {
        test_field_bit_roundtrip::<P384>();
    }

    #[test]
    fn test_p384_encoding_roundtrip() {
        test_field_encoding_roundtrip::<P384>();
    }

    #[test]
    fn test_p384_edges() {
        test_field_edges::<P384>();
    }

    #[test]
    fn test_p384_ord_matches_canonical() {
        test_field_ord_matches_canonical::<P384>();
    }

    #[test]
    fn test_p384_serialize() {
        let mut rng = Prg::from_seed(Block::ZERO);

        for _ in 0..32 {
            let a: P384 = rng.random();
            let bytes: [u8; 48] = a.into();
            let b = P384::try_from(bytes).unwrap();
            assert_eq!(a, b);

            let vec_bytes: Vec<u8> = a.into();
            assert_eq!(vec_bytes, bytes.to_vec());
            assert_eq!(P384::try_from(vec_bytes).unwrap(), a);
        }
    }

    #[test]
    fn test_p384_serde_roundtrip() {
        test_field_serde_roundtrip::<P384>();
    }

    #[test]
    fn test_p384_canonical_encoding() {
        let modulus_le: [u8; 48] = P384Modulus::PARAMS
            .modulus()
            .as_ref()
            .to_le_byte_array()
            .into();
        test_field_canonical_bytes::<P384>(&modulus_le);

        let mut p_minus_one = modulus_le;
        p_minus_one[0] -= 1;
        let max = P384::try_from(p_minus_one).unwrap();
        assert_eq!(max.to_le_bytes(), p_minus_one.to_vec());
        assert_eq!(
            max.to_be_bytes(),
            p_minus_one.iter().rev().copied().collect::<Vec<_>>()
        );
        assert_eq!(Vec::<u8>::from(max), p_minus_one.to_vec());
        assert_eq!(P384::try_from(p_minus_one.to_vec()).unwrap(), max);

        assert!(P384::try_from(modulus_le).is_err());
        assert!(P384::try_from(modulus_le.to_vec()).is_err());
        assert!(P384::try_from(vec![0u8; 47]).is_err());
        assert!(P384::try_from(vec![0u8; 49]).is_err());
        assert!(P384::try_from([0xffu8; 48]).is_err());
    }

    #[test]
    fn test_p384_serde_rejects_noncanonical() {
        let modulus_le: [u8; 48] = P384Modulus::PARAMS
            .modulus()
            .as_ref()
            .to_le_byte_array()
            .into();
        let bad = bincode::serialize(&modulus_le.to_vec()).unwrap();
        assert!(bincode::deserialize::<P384>(&bad).is_err());

        for len in [47usize, 49] {
            let bad = bincode::serialize(&vec![0u8; len]).unwrap();
            assert!(bincode::deserialize::<P384>(&bad).is_err());
        }

        let mut p_minus_one = modulus_le;
        p_minus_one[0] -= 1;
        let good = bincode::serialize(&p_minus_one.to_vec()).unwrap();
        let decoded: P384 = bincode::deserialize(&good).unwrap();
        assert_eq!(decoded, P384::try_from(p_minus_one).unwrap());
    }

    #[test]
    fn test_p384_reduction() {
        let two_pow = P384::two_pow;
        let expected = two_pow(128) + two_pow(96) - two_pow(32) + P384::one();
        assert_eq!(two_pow(384), expected);
    }

    #[test]
    fn test_p384_reference_arithmetic() {
        let modulus_le: [u8; 48] = P384Modulus::PARAMS
            .modulus()
            .as_ref()
            .to_le_byte_array()
            .into();
        test_field_reference_arithmetic::<P384>(&modulus_le);
    }
}

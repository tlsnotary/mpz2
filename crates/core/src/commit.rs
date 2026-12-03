//! This module provides a hash commitment scheme for types which implement
//! [`CanonicalSerialize`].

use crate::{
    hash::{Hash, SecureHash},
    serialize::CanonicalSerialize,
};
use rand::{CryptoRng, Rng, RngExt, rng};
use serde::{Deserialize, Serialize};

/// Error associated with commitments
#[derive(Debug, thiserror::Error)]
#[allow(missing_docs)]
pub enum CommitmentError {
    #[error("Invalid decommitment")]
    InvalidDecommitment,
}

/// A 32 byte commitment nonce.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Nonce([u8; 32]);

impl Nonce {
    /// Creates a random 32 byte nonce using the provided RNG.
    fn random_with<R: Rng + CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self(rng.random())
    }

    /// Creates a random 32 byte nonce.
    fn random() -> Self {
        Self::random_with(&mut rng())
    }
}

/// Decommitment data for a commitment
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decommitment<T>
where
    T: CanonicalSerialize,
{
    nonce: Nonce,
    data: T,
}

impl<T> Decommitment<T>
where
    T: CanonicalSerialize,
{
    /// Creates a new decommitment
    pub fn new(data: T) -> Self {
        Self {
            nonce: Nonce::random(),
            data,
        }
    }

    /// Creates a new decommitment with a nonce drawn from the provided RNG.
    pub fn new_with_rng<R: Rng + CryptoRng + ?Sized>(data: T, rng: &mut R) -> Self {
        Self {
            nonce: Nonce::random_with(rng),
            data,
        }
    }

    /// Creates a new decommitment with the provided nonce
    pub fn new_with_nonce(data: T, nonce: Nonce) -> Self {
        Self { nonce, data }
    }

    /// Creates a hash commitment
    pub fn commit(&self) -> Hash {
        self.hash()
    }

    /// Verifies that the provided commitment corresponds to this decommitment
    pub fn verify(&self, commitment: &Hash) -> Result<(), CommitmentError> {
        if commitment != &self.commit() {
            return Err(CommitmentError::InvalidDecommitment);
        }

        Ok(())
    }

    /// Returns the data
    pub fn data(&self) -> &T {
        &self.data
    }

    /// Returns the nonce
    pub fn nonce(&self) -> &Nonce {
        &self.nonce
    }

    /// Returns the data
    pub fn into_inner(self) -> T {
        self.data
    }
}

/// A trait for committing to arbitrary data which implements
/// [`CanonicalSerialize`].
pub trait HashCommit
where
    Self: CanonicalSerialize + Sized,
{
    /// Creates a hash commitment to self
    fn hash_commit(self) -> (Decommitment<Self>, Hash) {
        let decommitment = Decommitment::new(self);
        let commitment = decommitment.commit();

        (decommitment, commitment)
    }

    /// Creates a hash commitment to self using a nonce drawn from the provided
    /// RNG.
    fn hash_commit_with_rng<R: Rng + CryptoRng + ?Sized>(
        self,
        rng: &mut R,
    ) -> (Decommitment<Self>, Hash) {
        let decommitment = Decommitment::new_with_rng(self, rng);
        let commitment = decommitment.commit();

        (decommitment, commitment)
    }
}

impl<T> HashCommit for T where T: serde::Serialize {}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{Block, prg::Prg};
    use rand::SeedableRng;

    #[test]
    fn test_commitment_with_rng_is_deterministic() {
        let message = [0, 1, 2, 3u8];
        let mut rng_a = Prg::from_seed(Block::ZERO);
        let mut rng_b = Prg::from_seed(Block::ZERO);

        let (decommitment_a, commitment_a) = message.hash_commit_with_rng(&mut rng_a);
        let (decommitment_b, commitment_b) = message.hash_commit_with_rng(&mut rng_b);

        assert_eq!(decommitment_a.nonce(), decommitment_b.nonce());
        assert_eq!(commitment_a, commitment_b);
        decommitment_a.verify(&commitment_a).unwrap();
        decommitment_b.verify(&commitment_b).unwrap();
    }

    #[test]
    fn test_commitment_pass() {
        let message = [0, 1, 2, 3u8];
        let (decommitment, commitment) = message.hash_commit();

        decommitment.verify(&commitment).unwrap();
    }

    #[test]
    fn test_commitment_invalid_nonce() {
        let message = [0, 1, 2, 3u8];
        let (mut decommitment, commitment) = message.hash_commit();

        decommitment.nonce.0[0] = decommitment.nonce.0[0].wrapping_add(1);

        let err = decommitment.verify(&commitment).unwrap_err();

        assert!(matches!(err, CommitmentError::InvalidDecommitment));
    }

    #[test]
    fn test_commitment_invalid_data() {
        let message = [0, 1, 2, 3u8];
        let (mut decommitment, commitment) = message.hash_commit();

        decommitment.data[0] = decommitment.data[0].wrapping_add(1);

        let err = decommitment.verify(&commitment).unwrap_err();

        assert!(matches!(err, CommitmentError::InvalidDecommitment));
    }
}

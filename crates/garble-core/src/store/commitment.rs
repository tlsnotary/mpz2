//! Commitments to output wire encodings.

use blake3::Hasher;
use mpz_memory_core::correlated::{Delta, Key, Mac};
use serde::{Deserialize, Serialize};

/// Commitment to both possible MACs of an output bit.
///
/// The two slots are indexed by the MAC's pointer bit (its least significant
/// bit): slot `0` commits to the MAC with LSB `0`, and slot `1` commits to the
/// MAC with LSB `1`. This lets the evaluator check its MAC without knowing the
/// garbler's key bit, while still accepting at most one MAC per pointer bit,
/// and therefore at most one MAC per decoded output value.
///
/// Each slot stores the full 256-bit BLAKE3 digest. Truncating the digest to
/// 128 bits would reduce collision security to about `2^64` by the birthday
/// bound, since a malicious garbler could find two same-LSB MACs that collide
/// for a known wire id in the same slot and learn a hidden input bit without
/// triggering an abort.
///
/// # Security
///
/// [On the Leakage of Corrupted Garbled Circuits][paper] proves that, in the
/// half-gates setting, even against an adversarial generator, output
/// commitments ensure that the output wires have at most two possible keys, so
/// an accepted output-label value carries at most the decoded output bit. Any
/// further predicate leakage arises not in the label but in the accept/abort
/// event: selective failure, which remains undetected with probability
/// `p - 2^{-k}` for `k` guessed bits under uniform independent inputs.
///
/// # When to use
///
/// These commitments should be used only when the evaluator's inputs are of a
/// kind whose partial leakage is acceptable — for example, hash outputs used
/// in a setting where partial leakage is tolerable — and never when those
/// inputs must remain fully private.
///
/// [paper]: https://eprint.iacr.org/2018/743
///          "Aurélien Dupin, David Pointcheval, and Christophe Bidan,
///          On the Leakage of Corrupted Garbled Circuits, ProvSec 2018"
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub struct OutputCommitment([[u8; 32]; 2]);

impl OutputCommitment {
    /// Size in bytes of a serialized output commitment.
    pub const BYTE_SIZE: usize = 2 * 32;

    /// Commits to the two MACs a key can authenticate for `id`, indexed by
    /// each MAC's pointer bit.
    pub fn new(id: u64, key: &Key, delta: &Delta) -> Self {
        let macs = [key.auth(false, delta), key.auth(true, delta)];
        let mut commitments = [[0u8; 32]; 2];

        for mac in macs {
            commitments[mac.pointer() as usize] = hash(id, &mac);
        }

        Self(commitments)
    }

    /// Checks that `mac` matches the commitment for its pointer bit.
    pub fn check(&self, id: u64, mac: &Mac) -> Result<(), OutputCommitmentError> {
        let [low, high] = &self.0;

        // Commitments must be different.
        if low == high {
            return Err(OutputCommitmentError {
                id,
                kind: OutputCommitmentErrorKind::Duplicate,
            });
        }

        let select = &self.0[mac.pointer() as usize];
        let expected = hash(id, mac);
        if &expected != select {
            return Err(OutputCommitmentError {
                id,
                kind: OutputCommitmentErrorKind::Invalid,
            });
        }

        Ok(())
    }
}

fn hash(id: u64, mac: &Mac) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(&id.to_be_bytes());
    hasher.update(mac.as_bytes());
    let out = hasher.finalize();
    out.as_bytes().to_owned()
}

/// Error for an invalid output commitment.
#[derive(Debug, thiserror::Error)]
#[error("invalid output commitment for id {id}, kind: {kind:?}")]
pub struct OutputCommitmentError {
    id: u64,
    kind: OutputCommitmentErrorKind,
}

#[derive(Debug)]
enum OutputCommitmentErrorKind {
    Duplicate,
    Invalid,
}

#[cfg(test)]
mod tests {
    use mpz_core::Block;
    use mpz_memory_core::correlated::{Delta, Key};
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    #[test]
    fn test_output_commitment_is_full_32_bytes_per_slot() {
        assert_eq!(std::mem::size_of::<OutputCommitment>(), 64);
        assert_eq!(OutputCommitment::BYTE_SIZE, 64);
    }

    #[test]
    fn test_output_commitment_checks_by_lsb() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        for key in [rng.random::<Key>(), {
            let mut block = Block::random(&mut rng);
            block.set_lsb(true);
            Key::from(block)
        }] {
            let commitment = OutputCommitment::new(7, &key, &delta);

            for bit in [false, true] {
                let mac = key.auth(bit, &delta);
                commitment.check(7, &mac).unwrap();
            }

            let mut wrong_mac = rng.random::<Key>().auth(false, &delta);
            wrong_mac.set_pointer(false);
            assert!(commitment.check(7, &wrong_mac).is_err());
        }
    }

    #[test]
    fn test_output_commitment_rejects_same_lsb_alternate() {
        let mut rng = StdRng::seed_from_u64(1);
        let delta = Delta::random(&mut rng);
        let key = rng.random::<Key>();
        let commitment = OutputCommitment::new(7, &key, &delta);
        let mac = key.auth(false, &delta);

        // The same MAC does not verify under a different output id.
        assert!(commitment.check(8, &mac).is_err());

        // An arbitrary alternate MAC with the same pointer bit cannot verify
        // against the same slot.
        let mut alternate = rng.random::<Key>().auth(false, &delta);
        alternate.set_pointer(mac.pointer());
        assert!(commitment.check(7, &alternate).is_err());
    }
}

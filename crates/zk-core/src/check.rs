//! QuickSilver consistency check.

use blake3::Hasher;
use cfg_if::cfg_if;
use mpz_core::{
    Block,
    bitvec::{BitSlice, BitVec},
};
use rand_chacha::{ChaCha12Rng, rand_core::SeedableRng};
use serde::{Deserialize, Serialize};
use zerocopy::IntoBytes;

use crate::vole::{vole_receiver, vole_sender};

type Result<T> = core::result::Result<T, CheckError>;

/// Chunk size for parallel processing of consistency check.
/// Large enough to saturate caches, small enough for effective work stealing.
const SEGMENT_SIZE: usize = 512;

/// Values sent from the prover to the verifier for the consistency check.
#[derive(Debug, Serialize, Deserialize)]
pub struct UV {
    u: Block,
    v: Block,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Triple {
    pub(crate) x: Block,
    pub(crate) y: Block,
    pub(crate) z: Block,
    pub(crate) x_bit: bool,
    pub(crate) y_bit: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Check {
    triples: Vec<Triple>,
    adjust: BitVec,
}

impl Check {
    /// Reserves capacity for at least `n` AND gates, returns the starting
    /// index.
    pub(crate) fn reserve(&mut self, n: usize) -> usize {
        let idx = self.triples.len();
        self.triples.resize_with(idx + n, Default::default);
        self.adjust.resize_with(idx + n, |_| Default::default());
        idx
    }

    pub(crate) fn write(&mut self, idx: usize, triples: &[Triple], adjust: &BitSlice) {
        self.triples[idx..idx + triples.len()].copy_from_slice(triples);
        self.adjust[idx..idx + triples.len()].copy_from_bitslice(adjust);
    }

    /// Returns `true` if there are gates to check.
    #[inline]
    pub(crate) fn wants_check(&self) -> bool {
        !self.triples.is_empty()
    }

    /// Executes the prover check, returning `U` and `V` defined in Figure 5,
    /// Step 7.b.
    pub(crate) fn check_prover(
        &mut self,
        transcript: &mut Hasher,
        svole_choices: &[bool],
        svole_ev: &[Block],
    ) -> Result<UV> {
        #[inline]
        fn compute_terms(triple: Triple, chi: Block) -> (Block, Block) {
            let Triple {
                x,
                y,
                z,
                x_bit,
                y_bit,
            } = triple;

            let u = x.gfmul(y).gfmul(chi);

            let a_10 = if x_bit { y } else { Block::ZERO };
            let a_11 = if y_bit { x } else { Block::ZERO };
            let v = (a_10 ^ a_11 ^ z).gfmul(chi);

            (u, v)
        }

        let adjust_len = self.adjust.len();
        transcript.update(&self.adjust.as_raw_slice().as_bytes()[..adjust_len.div_ceil(8)]);

        let macs = &self.triples;

        let seed = *transcript.finalize().as_bytes();
        let rng = ChaCha12Rng::from_seed(seed);

        let process_segment = |rng: &mut ChaCha12Rng, segment: &[Triple]| {
            use rand_chacha::rand_core::Rng;

            let mut u_acc = Block::ZERO;
            let mut v_acc = Block::ZERO;
            let mut chi = Block::ZERO;

            for &triple in segment {
                rng.fill_bytes(chi.as_mut());

                let (u, v) = compute_terms(triple, chi);
                u_acc ^= u;
                v_acc ^= v;
            }
            (u_acc, v_acc)
        };

        cfg_if! {
            if #[cfg(feature = "rayon")] {
                use rayon::prelude::*;

                let (mut u, mut v) = macs
                    .par_chunks(SEGMENT_SIZE)
                    .enumerate()
                    .map(
                        |(stream_id, segment)| {
                            let mut rng = rng.clone();
                            rng.set_stream(stream_id as u64);
                            process_segment(&mut rng, segment)
                        }
                    )
                    .reduce(
                        || (Block::ZERO, Block::ZERO),
                        |(u1, v1), (u2, v2)| (u1 ^ u2, v1 ^ v2),
                    );
            } else {
                let (mut u, mut v) = macs
                    .chunks(SEGMENT_SIZE)
                    .enumerate()
                    .map(|(stream_id, segment)| {
                        let mut rng = rng.clone();
                        rng.set_stream(stream_id as u64);
                        process_segment(&mut rng, segment)
                    })
                    .fold(
                        (Block::ZERO, Block::ZERO),
                        |(u1, v1), (u2, v2)| (u1 ^ u2, v1 ^ v2),
                    );
            }
        }

        // Keep the capacity for the next check; still consumed on error.
        self.triples.clear();

        let (a_0, a_1) = vole_receiver(
            svole_choices.try_into().map_err(|_| CheckError::SVole)?,
            svole_ev.try_into().map_err(|_| CheckError::SVole)?,
        );

        u ^= a_0;
        v ^= a_1;

        transcript.update(&u.to_bytes());
        transcript.update(&v.to_bytes());

        self.adjust.clear();

        Ok(UV { u, v })
    }

    /// Executes the verifier check, returning `W` defined in Figure 5, Step
    /// 7.c.
    pub(crate) fn check_verifier(
        &mut self,
        transcript: &mut Hasher,
        delta: &Block,
        svole_keys: &[Block],
        uv: UV,
    ) -> Result<()> {
        #[inline]
        fn compute_term(triple: Triple, chi: Block, delta: &Block) -> Block {
            let Triple { x, y, z, .. } = triple;
            let b = x.gfmul(y) ^ delta.gfmul(z);
            b.gfmul(chi)
        }

        let adjust_len = self.adjust.len();
        transcript.update(&self.adjust.as_raw_slice().as_bytes()[..adjust_len.div_ceil(8)]);

        let keys = &self.triples;

        let seed = *transcript.finalize().as_bytes();
        let rng = ChaCha12Rng::from_seed(seed);

        let process_segment = |rng: &mut ChaCha12Rng, segment: &[Triple]| {
            use rand_chacha::rand_core::Rng;

            let mut w_acc = Block::ZERO;
            let mut chi = Block::ZERO;

            for &triple in segment {
                rng.fill_bytes(chi.as_mut());

                let w = compute_term(triple, chi, delta);
                w_acc ^= w;
            }

            w_acc
        };

        cfg_if! {
            if #[cfg(feature = "rayon")] {
                use rayon::prelude::*;

                let mut w = keys
                    .par_chunks(SEGMENT_SIZE)
                    .enumerate()
                    .map(
                        |(stream_id, segment)| {
                            let mut rng = rng.clone();
                            rng.set_stream(stream_id as u64);
                            process_segment(&mut rng, segment)
                        }
                    )
                    .reduce(
                        || Block::ZERO,
                        |w1, w2| w1 ^ w2,
                    );
            } else {
                let mut w = keys
                    .chunks(SEGMENT_SIZE)
                    .enumerate()
                    .map(|(stream_id, segment)| {
                        let mut rng = rng.clone();
                        rng.set_stream(stream_id as u64);
                        process_segment(&mut rng, segment)
                    })
                    .fold(Block::ZERO, |w1, w2| w1 ^ w2);
            }
        }

        // Same as above: keep the capacity, consume the triples even on error.
        self.triples.clear();

        let b = vole_sender(svole_keys.try_into().map_err(|_| CheckError::SVole)?);

        w ^= b;

        let UV { u, v } = uv;
        transcript.update(&u.to_bytes());
        transcript.update(&v.to_bytes());

        self.adjust.clear();

        if w != u ^ delta.gfmul(v) {
            // Invalid! Call the police.
            return Err(CheckError::Invalid);
        }

        Ok(())
    }

    /// Returns the total number of triples that need to be checked.
    pub(crate) fn total(&self) -> usize {
        self.triples.len()
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum CheckError {
    #[error("incorrect number of sVOLE instances provided")]
    SVole,
    #[error("invalid consistency check")]
    Invalid,
}

#[cfg(test)]
mod tests {
    use blake3::Hasher;
    use mpz_core::{Block, bitvec::BitVec};
    use mpz_memory_core::correlated::Delta;
    use mpz_ot_core::{
        ideal::rcot::IdealRCOT,
        rcot::{RCOTReceiverOutput, RCOTSenderOutput},
    };
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    struct Fixture {
        delta: Delta,
        prover: Check,
        verifier: Check,
        svole_choices: Vec<bool>,
        svole_ev: Vec<Block>,
        svole_keys: Vec<Block>,
    }

    fn fixture(even_delta: bool, tamper_prover: bool) -> Fixture {
        let mut rng = StdRng::seed_from_u64(0);
        let mut delta_block: Block = rng.random();
        if even_delta {
            delta_block.set_lsb(false);
        } else {
            delta_block.set_lsb(true);
        }
        let delta = Delta::from_block_unchecked(delta_block);

        let mut triples_p = Vec::new();
        let mut triples_v = Vec::new();
        let mut adjust = BitVec::new();

        for (x, y) in [(false, false), (false, true), (true, false), (true, true)] {
            let z = x & y;
            let kx: Block = rng.random();
            let ky: Block = rng.random();
            let kz: Block = rng.random();

            let mx = kx ^ if x { delta.as_block() } else { &Block::ZERO };
            let my = ky ^ if y { delta.as_block() } else { &Block::ZERO };
            let mz = kz ^ if z { delta.as_block() } else { &Block::ZERO };
            let mz = if tamper_prover { mz ^ Block::ONE } else { mz };

            triples_p.push(Triple {
                x: mx,
                y: my,
                z: mz,
                x_bit: x,
                y_bit: y,
            });
            triples_v.push(Triple {
                x: kx,
                y: ky,
                z: kz,
                x_bit: false,
                y_bit: false,
            });
            adjust.push(rng.random());
        }

        let mut prover = Check::default();
        let mut verifier = Check::default();
        let idx_p = prover.reserve(triples_p.len());
        prover.write(idx_p, &triples_p, &adjust);
        let idx_v = verifier.reserve(triples_v.len());
        verifier.write(idx_v, &triples_v, &adjust);

        let mut rcot = IdealRCOT::new(rng.random(), delta.into_inner());
        rcot.alloc(128);
        rcot.flush().unwrap();
        let (
            RCOTSenderOutput {
                keys: svole_keys, ..
            },
            RCOTReceiverOutput {
                choices: svole_choices,
                msgs: svole_ev,
                ..
            },
        ) = rcot.transfer(128).unwrap();

        Fixture {
            delta,
            prover,
            verifier,
            svole_choices,
            svole_ev,
            svole_keys,
        }
    }

    #[test]
    fn test_check_accepts_even_delta() {
        let mut f = fixture(true, false);
        let mut prover_transcript = Hasher::default();
        let mut verifier_transcript = Hasher::default();

        let uv = f
            .prover
            .check_prover(&mut prover_transcript, &f.svole_choices, &f.svole_ev)
            .unwrap();
        f.verifier
            .check_verifier(
                &mut verifier_transcript,
                f.delta.as_block(),
                &f.svole_keys,
                uv,
            )
            .unwrap();
    }

    #[test]
    fn test_check_accepts_odd_delta() {
        let mut f = fixture(false, false);
        let mut prover_transcript = Hasher::default();
        let mut verifier_transcript = Hasher::default();

        let uv = f
            .prover
            .check_prover(&mut prover_transcript, &f.svole_choices, &f.svole_ev)
            .unwrap();
        f.verifier
            .check_verifier(
                &mut verifier_transcript,
                f.delta.as_block(),
                &f.svole_keys,
                uv,
            )
            .unwrap();
    }

    #[test]
    fn test_check_rejects_tampered_prover_with_even_delta() {
        let mut f = fixture(true, true);
        let mut prover_transcript = Hasher::default();
        let mut verifier_transcript = Hasher::default();

        let uv = f
            .prover
            .check_prover(&mut prover_transcript, &f.svole_choices, &f.svole_ev)
            .unwrap();
        let err = f
            .verifier
            .check_verifier(
                &mut verifier_transcript,
                f.delta.as_block(),
                &f.svole_keys,
                uv,
            )
            .unwrap_err();
        assert!(matches!(err, CheckError::Invalid));
    }
}

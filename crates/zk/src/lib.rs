mod callstack;
mod config;
mod prover;
mod verifier;

pub use config::{ProverConfig, VerifierConfig};
pub use prover::Prover;
pub use verifier::Verifier;

#[cfg(test)]
mod tests {
    use mpz_circuits::AES128;
    use mpz_common::context::test_st_context;
    use mpz_ot::ideal::rcot::ideal_rcot;
    use mpz_vm_core::{
        Call,
        memory::{Array, binary::U8, correlated::Delta},
        prelude::*,
    };
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    #[tokio::test]
    async fn test_zk() {
        let mut rng = StdRng::seed_from_u64(0);
        run_zk(Delta::random(&mut rng)).await;
    }

    #[tokio::test]
    async fn test_zk_even_delta() {
        let mut rng = StdRng::seed_from_u64(0);
        let mut block: mpz_core::Block = rng.random();
        block.set_lsb(false);
        run_zk(Delta::from_block_unchecked(block)).await;
    }

    async fn run_zk(delta: Delta) {
        let mut rng = StdRng::seed_from_u64(0);
        let (mut ctx_p, mut ctx_v) = test_st_context(8);

        let (ot_send, ot_recv) = ideal_rcot(rng.random(), delta.into_inner());

        let mut prover = Prover::new(ProverConfig::default(), ot_recv);
        let mut verifier = Verifier::new(VerifierConfig::default(), delta, ot_send);

        let (ciphertext_p, ciphertext_v) = futures::join!(
            {
                let key: Array<U8, 16> = prover.alloc().unwrap();
                let msg: Array<U8, 16> = prover.alloc().unwrap();

                let ciphertext: Array<U8, 16> = prover
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                prover.mark_private(key).unwrap();
                prover.mark_public(msg).unwrap();

                prover.assign(key, [0u8; 16]).unwrap();
                prover.assign(msg, [42u8; 16]).unwrap();

                prover.commit(key).unwrap();
                prover.commit(msg).unwrap();

                let mut ciphertext = prover.decode(ciphertext).unwrap();

                async move {
                    prover.execute_all(&mut ctx_p).await.unwrap();
                    ciphertext.try_recv().unwrap().unwrap()
                }
            },
            {
                let key: Array<U8, 16> = verifier.alloc().unwrap();
                let msg: Array<U8, 16> = verifier.alloc().unwrap();

                let ciphertext: Array<U8, 16> = verifier
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                verifier.mark_blind(key).unwrap();
                verifier.mark_public(msg).unwrap();

                verifier.assign(msg, [42u8; 16]).unwrap();

                verifier.commit(key).unwrap();
                verifier.commit(msg).unwrap();

                let mut ciphertext = verifier.decode(ciphertext).unwrap();

                async move {
                    verifier.execute_all(&mut ctx_v).await.unwrap();
                    ciphertext.try_recv().unwrap().unwrap()
                }
            }
        );

        assert_eq!(ciphertext_p, ciphertext_v);
    }

    #[tokio::test]
    async fn test_zk_call_with_output() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);
        let (mut ctx_p, mut ctx_v) = test_st_context(8);

        let (ot_send, ot_recv) = ideal_rcot(rng.random(), delta.into_inner());

        let mut prover = Prover::new(ProverConfig::default(), ot_recv);
        let mut verifier = Verifier::new(VerifierConfig::default(), delta, ot_send);

        let (out_p, out_v) = futures::join!(
            {
                let key: Array<U8, 16> = prover.alloc().unwrap();
                let msg: Array<U8, 16> = prover.alloc().unwrap();

                // The output is used before its producer is submitted.
                let boundary: Array<U8, 16> = prover.alloc_output().unwrap();

                let ciphertext: Array<U8, 16> = prover
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                prover.mark_private(key).unwrap();
                prover.mark_public(msg).unwrap();

                prover
                    .call_into(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                        boundary,
                    )
                    .unwrap();

                prover.assign(key, [0u8; 16]).unwrap();
                prover.assign(msg, [42u8; 16]).unwrap();

                prover.commit(key).unwrap();
                prover.commit(msg).unwrap();

                let mut ciphertext = prover.decode(ciphertext).unwrap();

                async move {
                    prover.execute_all(&mut ctx_p).await.unwrap();
                    ciphertext.try_recv().unwrap().unwrap()
                }
            },
            {
                let key: Array<U8, 16> = verifier.alloc().unwrap();
                let msg: Array<U8, 16> = verifier.alloc().unwrap();

                let boundary: Array<U8, 16> = verifier.alloc_output().unwrap();

                let ciphertext: Array<U8, 16> = verifier
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                verifier.mark_blind(key).unwrap();
                verifier.mark_public(msg).unwrap();

                verifier
                    .call_into(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                        boundary,
                    )
                    .unwrap();

                verifier.assign(msg, [42u8; 16]).unwrap();

                verifier.commit(key).unwrap();
                verifier.commit(msg).unwrap();

                let mut ciphertext = verifier.decode(ciphertext).unwrap();

                async move {
                    verifier.execute_all(&mut ctx_v).await.unwrap();
                    ciphertext.try_recv().unwrap().unwrap()
                }
            }
        );

        assert_eq!(out_p, out_v);
    }

    #[tokio::test]
    async fn test_zk_private_input_decode() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);
        let (mut ctx_p, mut ctx_v) = test_st_context(8);

        let (ot_send, ot_recv) = ideal_rcot(rng.random(), delta.into_inner());

        let mut prover = Prover::new(ProverConfig::default(), ot_recv);
        let mut verifier = Verifier::new(VerifierConfig::default(), delta, ot_send);

        let value = [42u8; 16];

        let (_, decoded_v) = futures::join!(
            {
                let input: Array<U8, 16> = prover.alloc().unwrap();
                prover.mark_private(input).unwrap();
                prover.assign(input, value).unwrap();
                prover.commit(input).unwrap();
                // The prover proves its private input when decoding it.
                std::mem::drop(prover.decode(input).unwrap());

                async move {
                    prover.execute_all(&mut ctx_p).await.unwrap();
                }
            },
            {
                let input: Array<U8, 16> = verifier.alloc().unwrap();
                verifier.mark_blind(input).unwrap();
                verifier.commit(input).unwrap();
                let mut decoded = verifier.decode(input).unwrap();

                async move {
                    verifier.execute_all(&mut ctx_v).await.unwrap();
                    decoded.try_recv().unwrap().unwrap()
                }
            }
        );

        // The prover proves the MACs of its private input, so the verifier can
        // decode it.
        assert_eq!(decoded_v, value);
    }
}

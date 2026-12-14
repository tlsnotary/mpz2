//! [Two Halves Make a Whole \[ZRE15\]](https://eprint.iacr.org/2014/756) protocol with semi-honest security.

mod deps;
mod evaluator;
mod garbler;
mod link;

pub use evaluator::Evaluator;
pub use garbler::Garbler;
use mpz_memory_core::Slice;
use mpz_vm_core::Call;
use rangeset::{ops::Set, set::RangeSet};

/// Takes those calls from the `call_stack` which are ready for preprocessing.
fn take_preprocess_calls(call_stack: &mut Vec<(Call, Slice)>) -> Vec<(Call, Slice)> {
    let mut idx_outputs = RangeSet::default();
    call_stack
        // Extract calls which have no dependencies on other prior calls.
        .extract_if(.., |(call, output)| {
            if call
                .inputs()
                .iter()
                .all(|input| input.to_range().is_disjoint(&idx_outputs))
            {
                idx_outputs |= output.to_range();
                true
            } else {
                idx_outputs |= output.to_range();
                false
            }
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod test_utils;

#[cfg(test)]
mod tests {
    use mpz_circuits::AES128;
    use mpz_common::{Flush, context::test_st_context};
    use mpz_core::Block;
    use mpz_memory_core::{
        Array, FromRaw, MemoryExt, ToRaw, ViewExt,
        binary::{Binary, U8},
        correlated::Delta,
    };
    use mpz_ot::{
        cot::{COTReceiver, COTSender},
        ideal::cot::{IdealCOTReceiver, IdealCOTSender, ideal_cot},
    };
    use mpz_vm_core::{Call, Callable, CallableExt, Execute, Vm};
    use rand::{SeedableRng, rngs::StdRng};

    use super::*;

    fn aes_128(key: [u8; 16], msg: [u8; 16]) -> [u8; 16] {
        use aes::{
            Aes128,
            cipher::{BlockCipherEncrypt, KeyInit},
        };

        let aes = Aes128::new_from_slice(&key).unwrap();
        let mut ciphertext = msg.into();
        aes.encrypt_block(&mut ciphertext);
        ciphertext.into()
    }

    #[test]
    fn test_semihonest_is_vm() {
        fn is_vm<T: Vm<Binary>>() {}
        is_vm::<Garbler<IdealCOTSender>>();
        is_vm::<Evaluator<IdealCOTReceiver>>();
    }

    #[tokio::test]
    async fn test_semihonest() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let (gen_out, ev_out) = futures::join!(
            async {
                let key: Array<U8, 16> = gb.alloc().unwrap();
                let msg: Array<U8, 16> = gb.alloc().unwrap();

                gb.mark_private(key).unwrap();
                gb.mark_blind(msg).unwrap();

                let ciphertext: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                let mut ciphertext = gb.decode(ciphertext).unwrap();

                gb.assign(key, [0u8; 16]).unwrap();
                gb.commit(key).unwrap();
                gb.commit(msg).unwrap();

                gb.execute_all(&mut ctx_a).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            },
            async {
                let key: Array<U8, 16> = ev.alloc().unwrap();
                let msg: Array<U8, 16> = ev.alloc().unwrap();

                ev.mark_blind(key).unwrap();
                ev.mark_private(msg).unwrap();

                let ciphertext: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                let mut ciphertext = ev.decode(ciphertext).unwrap();

                ev.assign(msg, [42u8; 16]).unwrap();
                ev.commit(key).unwrap();
                ev.commit(msg).unwrap();

                ev.execute_all(&mut ctx_b).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            }
        );

        assert_eq!(gen_out, ev_out);
    }

    #[tokio::test]
    async fn test_semihonest_skip_empty_flushes() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let secret = [42u8; 16];

        let (gb_out, ev_out) = futures::join!(
            async {
                // Evaluator input, decoded by the garbler.
                let input: Array<U8, 16> = gb.alloc().unwrap();
                gb.mark_blind(input).unwrap();

                let mut decoded = gb.decode(input).unwrap();
                gb.commit(input).unwrap();

                gb.execute_all(&mut ctx_a).await.unwrap();
                decoded.try_recv().unwrap().unwrap()
            },
            async {
                let input: Array<U8, 16> = ev.alloc().unwrap();
                ev.mark_private(input).unwrap();
                ev.assign(input, secret).unwrap();

                let mut decoded = ev.decode(input).unwrap();
                ev.commit(input).unwrap();

                ev.execute_all(&mut ctx_b).await.unwrap();
                decoded.try_recv().unwrap().unwrap()
            }
        );

        assert_eq!(gb_out, secret);
        assert_eq!(ev_out, secret);
    }

    #[tokio::test]
    async fn test_semihonest_nothing_to_do() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        gb.flush(&mut ctx_a).await.unwrap();
        ev.flush(&mut ctx_b).await.unwrap();
    }

    #[tokio::test]
    async fn test_semihonest_preprocess() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let (gen_out, ev_out) = futures::join!(
            async {
                let key: Array<U8, 16> = gb.alloc().unwrap();
                let msg: Array<U8, 16> = gb.alloc().unwrap();

                gb.mark_private(key).unwrap();
                gb.mark_blind(msg).unwrap();

                let output: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                // Chain the AES calls.
                let ciphertext: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(output)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                let mut ciphertext = gb.decode(ciphertext).unwrap();

                assert!(gb.wants_preprocess());
                gb.preprocess(&mut ctx_a).await.unwrap();

                gb.assign(key, [0u8; 16]).unwrap();
                gb.commit(key).unwrap();
                gb.commit(msg).unwrap();

                gb.execute_all(&mut ctx_a).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            },
            async {
                let key: Array<U8, 16> = ev.alloc().unwrap();
                let msg: Array<U8, 16> = ev.alloc().unwrap();

                ev.mark_blind(key).unwrap();
                ev.mark_private(msg).unwrap();

                let output: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                // Chain the AES calls.
                let ciphertext: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(output)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                let mut ciphertext = ev.decode(ciphertext).unwrap();

                assert!(ev.wants_preprocess());
                ev.preprocess(&mut ctx_b).await.unwrap();

                ev.assign(msg, [42u8; 16]).unwrap();
                ev.commit(key).unwrap();
                ev.commit(msg).unwrap();

                ev.execute_all(&mut ctx_b).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            }
        );

        assert_eq!(gen_out, ev_out);
    }

    #[tokio::test]
    async fn test_semihonest_link_output() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let (gen_out, ev_out) = futures::join!(
            async {
                let key: Array<U8, 16> = gb.alloc().unwrap();
                let msg: Array<U8, 16> = gb.alloc().unwrap();
                let key2: Array<U8, 16> = gb.alloc().unwrap();

                gb.mark_private(key).unwrap();
                gb.mark_blind(msg).unwrap();
                gb.mark_public(key2).unwrap();

                // This output is used by the suffix before its producer is
                // submitted.
                let boundary: Array<U8, 16> = gb.alloc_output().unwrap();

                let ciphertext: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key2)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                let mut ciphertext = gb.decode(ciphertext).unwrap();

                // Preprocess the suffix first.
                gb.preprocess(&mut ctx_a).await.unwrap();

                // Add the producer of the boundary output.
                gb.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    boundary,
                )
                .unwrap();

                gb.preprocess(&mut ctx_a).await.unwrap();

                gb.assign(key, [0u8; 16]).unwrap();
                gb.assign(key2, [1u8; 16]).unwrap();
                gb.commit(key).unwrap();
                gb.commit(msg).unwrap();
                gb.commit(key2).unwrap();

                gb.execute_all(&mut ctx_a).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            },
            async {
                let key: Array<U8, 16> = ev.alloc().unwrap();
                let msg: Array<U8, 16> = ev.alloc().unwrap();
                let key2: Array<U8, 16> = ev.alloc().unwrap();

                ev.mark_blind(key).unwrap();
                ev.mark_private(msg).unwrap();
                ev.mark_public(key2).unwrap();

                let boundary: Array<U8, 16> = ev.alloc_output().unwrap();

                let ciphertext: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key2)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                let mut ciphertext = ev.decode(ciphertext).unwrap();

                // Preprocess the suffix first.
                ev.preprocess(&mut ctx_b).await.unwrap();

                // Add the producer of the boundary output.
                ev.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    boundary,
                )
                .unwrap();

                ev.preprocess(&mut ctx_b).await.unwrap();

                ev.assign(msg, [42u8; 16]).unwrap();
                ev.assign(key2, [1u8; 16]).unwrap();
                ev.commit(key).unwrap();
                ev.commit(msg).unwrap();
                ev.commit(key2).unwrap();

                ev.execute_all(&mut ctx_b).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            }
        );

        // The test knows both parties' inputs (`key = 0`, `msg = 42`, and the
        // public `key2 = 1`), so the expected result is the plaintext AES
        // computation over the same circuit: AES(key2, AES(key, msg)).
        let expected = aes_128([1u8; 16], aes_128([0u8; 16], [42u8; 16]));

        assert_eq!(gen_out, ev_out);
        assert_eq!(gen_out, expected);
        assert_eq!(ev_out, expected);
    }

    #[tokio::test]
    async fn test_semihonest_link_duplicate_producer() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let ((gb_dup, gb_late, gen_out), (ev_dup, ev_late, ev_out)) = futures::join!(
            async {
                let key: Array<U8, 16> = gb.alloc().unwrap();
                let msg: Array<U8, 16> = gb.alloc().unwrap();
                let key2: Array<U8, 16> = gb.alloc().unwrap();

                gb.mark_private(key).unwrap();
                gb.mark_blind(msg).unwrap();
                gb.mark_public(key2).unwrap();

                // The consumer uses the boundary before its producer is
                // submitted, which makes the output pending.
                let boundary: Array<U8, 16> = gb.alloc_output().unwrap();
                let ciphertext: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key2)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let mut ciphertext = gb.decode(ciphertext).unwrap();

                let producer = || {
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap()
                };

                // The first producer is accepted; a second producer for the
                // same output is rejected before anything is preprocessed.
                gb.call_into(producer(), boundary).unwrap();
                let dup = gb.call_into(producer(), boundary).unwrap_err();

                // Preprocess the consumer and the first producer together.
                gb.preprocess(&mut ctx_a).await.unwrap();

                // Once the first producer is preprocessed the output is
                // ready, so a late second producer is rejected as well.
                let late = gb.call_into(producer(), boundary).unwrap_err();

                gb.assign(key, [0u8; 16]).unwrap();
                gb.assign(key2, [1u8; 16]).unwrap();
                gb.commit(key).unwrap();
                gb.commit(msg).unwrap();
                gb.commit(key2).unwrap();

                gb.execute_all(&mut ctx_a).await.unwrap();
                (
                    dup.to_string(),
                    late.to_string(),
                    ciphertext.try_recv().unwrap().unwrap(),
                )
            },
            async {
                let key: Array<U8, 16> = ev.alloc().unwrap();
                let msg: Array<U8, 16> = ev.alloc().unwrap();
                let key2: Array<U8, 16> = ev.alloc().unwrap();

                ev.mark_blind(key).unwrap();
                ev.mark_private(msg).unwrap();
                ev.mark_public(key2).unwrap();

                let boundary: Array<U8, 16> = ev.alloc_output().unwrap();
                let ciphertext: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key2)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let mut ciphertext = ev.decode(ciphertext).unwrap();

                let producer = || {
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap()
                };

                ev.call_into(producer(), boundary).unwrap();
                let dup = ev.call_into(producer(), boundary).unwrap_err();

                ev.preprocess(&mut ctx_b).await.unwrap();

                let late = ev.call_into(producer(), boundary).unwrap_err();

                ev.assign(msg, [42u8; 16]).unwrap();
                ev.assign(key2, [1u8; 16]).unwrap();
                ev.commit(key).unwrap();
                ev.commit(msg).unwrap();
                ev.commit(key2).unwrap();

                ev.execute_all(&mut ctx_b).await.unwrap();
                (
                    dup.to_string(),
                    late.to_string(),
                    ciphertext.try_recv().unwrap().unwrap(),
                )
            }
        );

        assert!(gb_dup.contains("already has a producer"), "{gb_dup}");
        assert!(ev_dup.contains("already has a producer"), "{ev_dup}");
        assert!(gb_late.contains("not pending"), "{gb_late}");
        assert!(ev_late.contains("not pending"), "{ev_late}");

        let expected = aes_128([1u8; 16], aes_128([0u8; 16], [42u8; 16]));
        assert_eq!(gen_out, expected);
        assert_eq!(ev_out, expected);
    }

    #[tokio::test]
    async fn test_semihonest_link_corrupt_label_is_detected() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        // Send a well-formed link label with the wrong value.
        gb.set_corrupt_link_label(true);

        let key: Array<U8, 16> = gb.alloc().unwrap();
        let msg: Array<U8, 16> = gb.alloc().unwrap();
        let key2: Array<U8, 16> = gb.alloc().unwrap();
        gb.mark_private(key).unwrap();
        gb.mark_blind(msg).unwrap();
        gb.mark_public(key2).unwrap();

        let ev_key: Array<U8, 16> = ev.alloc().unwrap();
        let ev_msg: Array<U8, 16> = ev.alloc().unwrap();
        let ev_key2: Array<U8, 16> = ev.alloc().unwrap();
        ev.mark_blind(ev_key).unwrap();
        ev.mark_private(ev_msg).unwrap();
        ev.mark_public(ev_key2).unwrap();

        // A consumer uses each side's boundary before its producer exists.
        let boundary: Array<U8, 16> = gb.alloc_output().unwrap();
        let gb_ciphertext: Array<U8, 16> = gb
            .call(
                Call::builder(AES128.clone())
                    .arg(key2)
                    .arg(boundary)
                    .build()
                    .unwrap(),
            )
            .unwrap();
        let _gb_ciphertext = gb.decode(gb_ciphertext).unwrap();

        let ev_boundary: Array<U8, 16> = ev.alloc_output().unwrap();
        let ciphertext: Array<U8, 16> = ev
            .call(
                Call::builder(AES128.clone())
                    .arg(ev_key2)
                    .arg(ev_boundary)
                    .build()
                    .unwrap(),
            )
            .unwrap();
        let _ciphertext = ev.decode(ciphertext).unwrap();

        let (gb_res, ev_res) = futures::join!(gb.preprocess(&mut ctx_a), ev.preprocess(&mut ctx_b));
        gb_res.unwrap();
        ev_res.unwrap();

        gb.call_into(
            Call::builder(AES128.clone())
                .arg(key)
                .arg(msg)
                .build()
                .unwrap(),
            boundary,
        )
        .unwrap();
        ev.call_into(
            Call::builder(AES128.clone())
                .arg(ev_key)
                .arg(ev_msg)
                .build()
                .unwrap(),
            ev_boundary,
        )
        .unwrap();

        let (gb_res, ev_res) = futures::join!(gb.preprocess(&mut ctx_a), ev.preprocess(&mut ctx_b));
        gb_res.unwrap();
        ev_res.unwrap();

        gb.assign(key, [0u8; 16]).unwrap();
        gb.assign(key2, [1u8; 16]).unwrap();
        gb.commit(key).unwrap();
        gb.commit(msg).unwrap();
        gb.commit(key2).unwrap();

        ev.assign(ev_msg, [42u8; 16]).unwrap();
        ev.assign(ev_key2, [1u8; 16]).unwrap();
        ev.commit(ev_key).unwrap();
        ev.commit(ev_msg).unwrap();
        ev.commit(ev_key2).unwrap();

        // Exchange the decode info; the evaluator then applies the corrupt
        // label while executing and detects the invalid output commitment.
        let (gb_res, ev_res) = futures::join!(gb.flush(&mut ctx_a), ev.flush(&mut ctx_b));
        gb_res.unwrap();
        ev_res.unwrap();

        let err = ev.execute(&mut ctx_b).await.unwrap_err();
        assert!(
            err.to_string().contains("output commitment"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_semihonest_link_batched_preprocess() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let (gen_out, ev_out) = futures::join!(
            async {
                let key: Array<U8, 16> = gb.alloc().unwrap();
                let msg: Array<U8, 16> = gb.alloc().unwrap();

                gb.mark_private(key).unwrap();
                gb.mark_blind(msg).unwrap();

                let boundary: Array<U8, 16> = gb.alloc_output().unwrap();

                let ciphertext: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let mut ciphertext = gb.decode(ciphertext).unwrap();

                // Submit the producer before the consumer is preprocessed, so
                // both calls are preprocessed in the same batch.
                gb.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    boundary,
                )
                .unwrap();

                gb.preprocess(&mut ctx_a).await.unwrap();

                gb.assign(key, [0u8; 16]).unwrap();
                gb.commit(key).unwrap();
                gb.commit(msg).unwrap();

                gb.execute_all(&mut ctx_a).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            },
            async {
                let key: Array<U8, 16> = ev.alloc().unwrap();
                let msg: Array<U8, 16> = ev.alloc().unwrap();

                ev.mark_blind(key).unwrap();
                ev.mark_private(msg).unwrap();

                let boundary: Array<U8, 16> = ev.alloc_output().unwrap();

                let ciphertext: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let mut ciphertext = ev.decode(ciphertext).unwrap();

                ev.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    boundary,
                )
                .unwrap();

                ev.preprocess(&mut ctx_b).await.unwrap();

                ev.assign(msg, [42u8; 16]).unwrap();
                ev.commit(key).unwrap();
                ev.commit(msg).unwrap();

                ev.execute_all(&mut ctx_b).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            }
        );

        assert_eq!(gen_out, ev_out);
    }

    #[tokio::test]
    async fn test_semihonest_link_fan_out() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let (gen_out, ev_out) = futures::join!(
            async {
                let key: Array<U8, 16> = gb.alloc().unwrap();
                let msg: Array<U8, 16> = gb.alloc().unwrap();
                let key2: Array<U8, 16> = gb.alloc().unwrap();

                gb.mark_private(key).unwrap();
                gb.mark_blind(msg).unwrap();
                gb.mark_public(key2).unwrap();

                let boundary: Array<U8, 16> = gb.alloc_output().unwrap();

                // Two consumers use the same output before its producer.
                let first: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key2)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let second: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(boundary)
                            .arg(key2)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                let mut first = gb.decode(first).unwrap();
                let mut second = gb.decode(second).unwrap();

                gb.preprocess(&mut ctx_a).await.unwrap();

                gb.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    boundary,
                )
                .unwrap();

                gb.preprocess(&mut ctx_a).await.unwrap();

                gb.assign(key, [0u8; 16]).unwrap();
                gb.assign(key2, [1u8; 16]).unwrap();
                gb.commit(key).unwrap();
                gb.commit(msg).unwrap();
                gb.commit(key2).unwrap();

                gb.execute_all(&mut ctx_a).await.unwrap();
                (
                    first.try_recv().unwrap().unwrap(),
                    second.try_recv().unwrap().unwrap(),
                )
            },
            async {
                let key: Array<U8, 16> = ev.alloc().unwrap();
                let msg: Array<U8, 16> = ev.alloc().unwrap();
                let key2: Array<U8, 16> = ev.alloc().unwrap();

                ev.mark_blind(key).unwrap();
                ev.mark_private(msg).unwrap();
                ev.mark_public(key2).unwrap();

                let boundary: Array<U8, 16> = ev.alloc_output().unwrap();

                let first: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key2)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let second: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(boundary)
                            .arg(key2)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                let mut first = ev.decode(first).unwrap();
                let mut second = ev.decode(second).unwrap();

                ev.preprocess(&mut ctx_b).await.unwrap();

                ev.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    boundary,
                )
                .unwrap();

                ev.preprocess(&mut ctx_b).await.unwrap();

                ev.assign(msg, [42u8; 16]).unwrap();
                ev.assign(key2, [1u8; 16]).unwrap();
                ev.commit(key).unwrap();
                ev.commit(msg).unwrap();
                ev.commit(key2).unwrap();

                ev.execute_all(&mut ctx_b).await.unwrap();
                (
                    first.try_recv().unwrap().unwrap(),
                    second.try_recv().unwrap().unwrap(),
                )
            }
        );

        assert_eq!(gen_out, ev_out);
    }

    #[tokio::test]
    async fn test_semihonest_link_chain() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let (gen_out, ev_out) = futures::join!(
            async {
                let key: Array<U8, 16> = gb.alloc().unwrap();
                let msg: Array<U8, 16> = gb.alloc().unwrap();
                let key2: Array<U8, 16> = gb.alloc().unwrap();

                gb.mark_private(key).unwrap();
                gb.mark_blind(msg).unwrap();
                gb.mark_public(key2).unwrap();

                // `outer` is produced from `inner`, which is in turn produced
                // from the private inputs. Both boundaries are consumed before
                // their producers are submitted.
                let inner: Array<U8, 16> = gb.alloc_output().unwrap();
                let outer: Array<U8, 16> = gb.alloc_output().unwrap();

                let ciphertext: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key2)
                            .arg(outer)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let mut ciphertext = gb.decode(ciphertext).unwrap();

                gb.preprocess(&mut ctx_a).await.unwrap();

                gb.call_into(
                    Call::builder(AES128.clone())
                        .arg(key2)
                        .arg(inner)
                        .build()
                        .unwrap(),
                    outer,
                )
                .unwrap();
                gb.preprocess(&mut ctx_a).await.unwrap();

                gb.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    inner,
                )
                .unwrap();
                gb.preprocess(&mut ctx_a).await.unwrap();

                gb.assign(key, [0u8; 16]).unwrap();
                gb.assign(key2, [1u8; 16]).unwrap();
                gb.commit(key).unwrap();
                gb.commit(msg).unwrap();
                gb.commit(key2).unwrap();

                gb.execute_all(&mut ctx_a).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            },
            async {
                let key: Array<U8, 16> = ev.alloc().unwrap();
                let msg: Array<U8, 16> = ev.alloc().unwrap();
                let key2: Array<U8, 16> = ev.alloc().unwrap();

                ev.mark_blind(key).unwrap();
                ev.mark_private(msg).unwrap();
                ev.mark_public(key2).unwrap();

                let inner: Array<U8, 16> = ev.alloc_output().unwrap();
                let outer: Array<U8, 16> = ev.alloc_output().unwrap();

                let ciphertext: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key2)
                            .arg(outer)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let mut ciphertext = ev.decode(ciphertext).unwrap();

                ev.preprocess(&mut ctx_b).await.unwrap();

                ev.call_into(
                    Call::builder(AES128.clone())
                        .arg(key2)
                        .arg(inner)
                        .build()
                        .unwrap(),
                    outer,
                )
                .unwrap();
                ev.preprocess(&mut ctx_b).await.unwrap();

                ev.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    inner,
                )
                .unwrap();
                ev.preprocess(&mut ctx_b).await.unwrap();

                ev.assign(msg, [42u8; 16]).unwrap();
                ev.assign(key2, [1u8; 16]).unwrap();
                ev.commit(key).unwrap();
                ev.commit(msg).unwrap();
                ev.commit(key2).unwrap();

                ev.execute_all(&mut ctx_b).await.unwrap();
                ciphertext.try_recv().unwrap().unwrap()
            }
        );

        assert_eq!(gen_out, ev_out);
    }

    #[test]
    fn test_semihonest_link_rejects_cycles() {
        let aes_call = |a: Array<U8, 16>, b: Array<U8, 16>| {
            Call::builder(AES128.clone()).arg(a).arg(b).build().unwrap()
        };
        let expected = "producer depends on its own output";

        let mut gb = test_utils::garbler();
        let key: Array<U8, 16> = gb.alloc().unwrap();
        let msg: Array<U8, 16> = gb.alloc().unwrap();
        let key2: Array<U8, 16> = gb.alloc().unwrap();
        gb.mark_private(key).unwrap();
        gb.mark_blind(msg).unwrap();
        gb.mark_public(key2).unwrap();

        let boundary: Array<U8, 16> = gb.alloc_output().unwrap();
        let consumer: Array<U8, 16> = gb.call(aes_call(key2, boundary)).unwrap();

        let err = gb.call_into(aes_call(key, boundary), boundary).unwrap_err();
        assert!(err.to_string().contains(expected));

        let err = gb
            .call_into(aes_call(key2, consumer), boundary)
            .unwrap_err();
        assert!(err.to_string().contains(expected));

        let mut ev = test_utils::evaluator();
        let key: Array<U8, 16> = ev.alloc().unwrap();
        let msg: Array<U8, 16> = ev.alloc().unwrap();
        let key2: Array<U8, 16> = ev.alloc().unwrap();
        ev.mark_blind(key).unwrap();
        ev.mark_private(msg).unwrap();
        ev.mark_public(key2).unwrap();

        let boundary: Array<U8, 16> = ev.alloc_output().unwrap();
        let consumer: Array<U8, 16> = ev.call(aes_call(key2, boundary)).unwrap();

        let err = ev.call_into(aes_call(key, boundary), boundary).unwrap_err();
        assert!(err.to_string().contains(expected));

        let err = ev
            .call_into(aes_call(key2, consumer), boundary)
            .unwrap_err();
        assert!(err.to_string().contains(expected));
    }

    #[test]
    fn test_semihonest_link_rejects_partial_output_slices() {
        let aes_call = |a: Array<U8, 16>, b: Array<U8, 16>| {
            Call::builder(AES128.clone()).arg(a).arg(b).build().unwrap()
        };
        let expected = "not an exact allocated output";

        let mut gb = test_utils::garbler();
        let key: Array<U8, 16> = gb.alloc().unwrap();
        let msg: Array<U8, 16> = gb.alloc().unwrap();
        let output = gb.alloc_output_raw(256).unwrap();
        let (partial, _) = output.split_at(128);
        let partial = <Array<U8, 16> as FromRaw<Binary>>::from_raw(partial);

        let err = gb
            .call::<Array<U8, 16>>(aes_call(key, partial))
            .unwrap_err();
        assert!(err.to_string().contains(expected));

        let err = gb
            .call_into(aes_call(key, msg), partial.to_raw())
            .unwrap_err();
        assert!(err.to_string().contains(expected));

        let mut ev = test_utils::evaluator();
        let key: Array<U8, 16> = ev.alloc().unwrap();
        let msg: Array<U8, 16> = ev.alloc().unwrap();
        let output = ev.alloc_output_raw(256).unwrap();
        let (partial, _) = output.split_at(128);
        let partial = <Array<U8, 16> as FromRaw<Binary>>::from_raw(partial);

        let err = ev
            .call::<Array<U8, 16>>(aes_call(key, partial))
            .unwrap_err();
        assert!(err.to_string().contains(expected));

        let err = ev
            .call_into(aes_call(key, msg), partial.to_raw())
            .unwrap_err();
        assert!(err.to_string().contains(expected));
    }

    #[test]
    fn test_semihonest_link_rejects_empty_output() {
        let mut gb = test_utils::garbler();
        let err = gb.alloc_output_raw(0).unwrap_err();
        assert!(err.to_string().contains("must be greater than zero"));

        let mut ev = test_utils::evaluator();
        let err = ev.alloc_output_raw(0).unwrap_err();
        assert!(err.to_string().contains("must be greater than zero"));
    }

    #[tokio::test]
    async fn test_semihonest_execute_linked_without_preprocess() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let (gen_err, ev_err) = futures::join!(
            async {
                let key: Array<U8, 16> = gb.alloc().unwrap();
                let msg: Array<U8, 16> = gb.alloc().unwrap();
                gb.mark_public(key).unwrap();
                gb.mark_public(msg).unwrap();

                // The consumer makes the output pending.
                let boundary: Array<U8, 16> = gb.alloc_output().unwrap();
                let _: Array<U8, 16> = gb
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                // The producer is ready to execute but was never
                // preprocessed, so its output has not been linked.
                gb.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    boundary,
                )
                .unwrap();

                gb.assign(key, [0u8; 16]).unwrap();
                gb.assign(msg, [1u8; 16]).unwrap();
                gb.commit(key).unwrap();
                gb.commit(msg).unwrap();

                gb.execute_all(&mut ctx_a).await.unwrap_err()
            },
            async {
                let key: Array<U8, 16> = ev.alloc().unwrap();
                let msg: Array<U8, 16> = ev.alloc().unwrap();
                ev.mark_public(key).unwrap();
                ev.mark_public(msg).unwrap();

                let boundary: Array<U8, 16> = ev.alloc_output().unwrap();
                let _: Array<U8, 16> = ev
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                ev.call_into(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(msg)
                        .build()
                        .unwrap(),
                    boundary,
                )
                .unwrap();

                ev.assign(key, [0u8; 16]).unwrap();
                ev.assign(msg, [1u8; 16]).unwrap();
                ev.commit(key).unwrap();
                ev.commit(msg).unwrap();

                ev.execute_all(&mut ctx_b).await.unwrap_err()
            }
        );

        assert!(gen_err.to_string().contains("must be preprocessed"));
        assert!(ev_err.to_string().contains("must be preprocessed"));
    }

    #[tokio::test]
    // Tests that OT is flushed when `preprocess` is called.
    async fn test_semihonest_concurrent_flush() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let (mut cot_send, mut cot_recv) = ideal_cot(delta.into_inner());

        // Put the sender and the receiver in a state where they want to flush.
        drop(cot_send.queue_send_cot(&[Block::default()]).unwrap());
        drop(cot_recv.queue_recv_cot(&[true]).unwrap());
        assert!(cot_send.wants_flush());
        assert!(cot_recv.wants_flush());

        let mut gb = Garbler::new(cot_send, [0u8; 16], delta);
        let mut ev = Evaluator::new(cot_recv);

        let (_, _) = futures::join!(
            async {
                gb.preprocess(&mut ctx_a).await.unwrap();
            },
            async {
                ev.preprocess(&mut ctx_b).await.unwrap();
            }
        );

        let gb_cot = gb.store().try_lock().unwrap().acquire_cot();
        let ev_cot = ev.store().try_lock().unwrap().acquire_cot();
        assert!(!gb_cot.wants_flush());
        assert!(!ev_cot.wants_flush());
    }
}

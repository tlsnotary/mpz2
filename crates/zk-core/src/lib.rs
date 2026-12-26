//! QuickSilver zk protocol https://eprint.iacr.org/2021/076

pub(crate) mod check;
mod prover;
pub mod store;
mod verifier;
pub(crate) mod view;
pub(crate) mod vole;

pub use check::UV;
pub use prover::{Prover, ProverError};
pub use verifier::{Verifier, VerifierError};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use blake3::Hasher;
    use mpz_circuits::{AES128, CircuitBuilder};
    use mpz_core::{Block, bitvec::BitVec};
    use mpz_memory_core::{
        Array, FromRaw, MemoryExt, ToRaw, ViewExt,
        binary::{Binary, U8},
        correlated::{Delta, Key, Mac},
    };
    use mpz_ot_core::{
        ideal::rcot::IdealRCOT,
        rcot::{RCOTReceiverOutput, RCOTSenderOutput},
    };
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use crate::store::{ProverStore, VerifierStore};

    use super::*;

    fn expected_aes(key: [u8; 16], msg: [u8; 16]) -> [u8; 16] {
        let cipher = aes::Aes128::new_from_slice(&key).unwrap();

        let mut msg = msg.into();
        cipher.encrypt_block(&mut msg);

        msg.into()
    }

    #[test]
    fn test_zk() {
        let mut rng = StdRng::seed_from_u64(0);
        run_zk(Delta::random(&mut rng));
    }

    #[test]
    fn test_zk_even_delta() {
        let mut rng = StdRng::seed_from_u64(0);
        let mut block: Block = rng.random();
        block.set_lsb(false);
        run_zk(Delta::from_block_unchecked(block));
    }

    fn run_zk(delta: Delta) {
        let mut rng = StdRng::seed_from_u64(0);
        let mut prover_transcript = Hasher::default();
        let mut verifier_transcript = Hasher::default();

        let key = [42u8; 16];
        let msg = [69u8; 16];
        let expected_ct = expected_aes(key, msg);

        let mut rcot = IdealRCOT::new(rng.random(), delta.into_inner());

        let mut prover_store = ProverStore::new();
        let mut verifier_store = VerifierStore::new(delta);

        let key_p: Array<U8, 16> = prover_store.alloc().unwrap();
        let msg_p: Array<U8, 16> = prover_store.alloc().unwrap();
        let ct_p = <Array<U8, 16> as FromRaw<Binary>>::from_raw(prover_store.alloc_output(128));

        let key_v: Array<U8, 16> = verifier_store.alloc().unwrap();
        let msg_v: Array<U8, 16> = verifier_store.alloc().unwrap();
        let ct_v = <Array<U8, 16> as FromRaw<Binary>>::from_raw(verifier_store.alloc_output(128));

        prover_store.mark_private(key_p).unwrap();
        prover_store.mark_public(msg_p).unwrap();

        verifier_store.mark_blind(key_v).unwrap();
        verifier_store.mark_public(msg_v).unwrap();

        prover_store.assign(key_p, key).unwrap();
        prover_store.assign(msg_p, msg).unwrap();
        prover_store.commit(key_p).unwrap();
        prover_store.commit(msg_p).unwrap();

        verifier_store.assign(msg_v, msg).unwrap();
        verifier_store.commit(key_v).unwrap();
        verifier_store.commit(msg_v).unwrap();

        let mut out_p = prover_store.decode(ct_p).unwrap();
        let mut out_v = verifier_store.decode(ct_v).unwrap();

        assert!(prover_store.wants_macs());
        assert!(verifier_store.wants_keys());

        let count = prover_store.mac_count();
        assert_eq!(verifier_store.key_count(), count);

        rcot.alloc(count);
        rcot.flush().unwrap();
        let (
            RCOTSenderOutput { keys, .. },
            RCOTReceiverOutput {
                choices: masks,
                msgs: macs,
                ..
            },
        ) = rcot.transfer(count).unwrap();
        let keys = Key::from_blocks(keys);
        let masks = BitVec::from_iter(masks);
        let macs = Mac::from_blocks(macs);

        prover_store.set_macs(&masks, &macs).unwrap();
        verifier_store.set_keys(&keys).unwrap();

        assert!(prover_store.wants_flush());
        assert!(verifier_store.wants_flush());

        let flush_p = prover_store.send_flush(&mut prover_transcript).unwrap();
        verifier_store.mark_flush_pending().unwrap();

        verifier_store
            .receive_flush(flush_p, &mut verifier_transcript)
            .unwrap();
        prover_store.complete_flush().unwrap();

        let mut prover = Prover::default();
        let mut verifier = Verifier::new(delta);

        let mut input_macs = Vec::new();
        input_macs.extend_from_slice(prover_store.try_get_macs(key_p.to_raw()).unwrap());
        input_macs.extend_from_slice(prover_store.try_get_macs(msg_p.to_raw()).unwrap());

        let mut input_bits = Vec::new();
        input_bits.extend(
            prover_store
                .try_get_bits(key_p.to_raw())
                .unwrap()
                .iter()
                .by_vals(),
        );
        input_bits.extend(
            prover_store
                .try_get_bits(msg_p.to_raw())
                .unwrap()
                .iter()
                .by_vals(),
        );

        let mut input_keys = Vec::new();
        input_keys.extend_from_slice(verifier_store.try_get_keys(key_v.to_raw()).unwrap());
        input_keys.extend_from_slice(verifier_store.try_get_keys(msg_v.to_raw()).unwrap());

        rcot.alloc(AES128.and_count());
        rcot.flush().unwrap();
        let (
            RCOTSenderOutput {
                keys: gate_keys, ..
            },
            RCOTReceiverOutput {
                choices: gate_masks,
                msgs: gate_macs,
                ..
            },
        ) = rcot.transfer(AES128.and_count()).unwrap();
        let gate_keys = Key::from_blocks(gate_keys);
        let gate_macs = Mac::from_blocks(gate_macs);

        let mut prover_exec = prover
            .execute(
                AES128.clone(),
                &input_macs,
                &input_bits,
                &gate_masks,
                &gate_macs,
            )
            .unwrap();
        let mut verifier_exec = verifier
            .execute(AES128.clone(), &input_keys, &gate_keys)
            .unwrap();
        let mut verifier_consumer = verifier_exec.consumer();

        for adjust in prover_exec.iter() {
            verifier_consumer.next(adjust);
        }

        let (output_macs, output_bits) = prover_exec.finish().unwrap();
        let output_keys = verifier_exec.finish().unwrap();

        assert!(prover.wants_check());
        assert!(verifier.wants_check());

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

        let uv = prover
            .check(&mut prover_transcript, &svole_choices, &svole_ev)
            .unwrap();
        verifier
            .check(&mut verifier_transcript, &svole_keys, uv)
            .unwrap();

        prover_store
            .set_output_macs(ct_p.to_raw(), &output_macs, &output_bits)
            .unwrap();
        verifier_store
            .set_output_keys(ct_v.to_raw(), &output_keys)
            .unwrap();

        assert!(prover_store.wants_flush());
        assert!(verifier_store.wants_flush());

        let flush_p = prover_store.send_flush(&mut prover_transcript).unwrap();
        verifier_store.mark_flush_pending().unwrap();

        verifier_store
            .receive_flush(flush_p, &mut verifier_transcript)
            .unwrap();
        prover_store.complete_flush().unwrap();

        let out_p = out_p.try_recv().unwrap().unwrap();
        let out_v = out_v.try_recv().unwrap().unwrap();

        assert_eq!(out_p, expected_ct);
        assert_eq!(out_v, expected_ct);
    }

    #[test]
    fn test_zk_inv_xor_and_even_delta() {
        let mut rng = StdRng::seed_from_u64(0);
        let mut delta_block: Block = rng.random();
        delta_block.set_lsb(false);
        let delta = Delta::from_block_unchecked(delta_block);

        let mut builder = CircuitBuilder::new();
        let a = builder.add_input();
        let b = builder.add_input();
        let and = builder.add_and_gate(a, b);
        let inv = builder.add_inv_gate(a);
        let xor = builder.add_xor_gate(inv, b);
        builder.add_output(and);
        builder.add_output(xor);
        let circ = Arc::new(builder.build().unwrap());

        let input_bits = vec![true, true];
        let input_keys = (0..2)
            .map(|_| Key::from(rng.random::<Block>()))
            .collect::<Vec<_>>();
        let input_macs = input_keys
            .iter()
            .zip(&input_bits)
            .map(|(key, &bit)| key.auth(bit, &delta))
            .collect::<Vec<_>>();

        let mut rcot = IdealRCOT::new(rng.random(), delta.into_inner());
        rcot.alloc(circ.and_count());
        rcot.flush().unwrap();
        let (
            RCOTSenderOutput {
                keys: gate_keys, ..
            },
            RCOTReceiverOutput {
                choices: gate_masks,
                msgs: gate_macs,
                ..
            },
        ) = rcot.transfer(circ.and_count()).unwrap();
        let gate_keys = Key::from_blocks(gate_keys);
        let gate_macs = Mac::from_blocks(gate_macs);

        let mut prover = Prover::default();
        let mut verifier = Verifier::new(delta);
        let mut prover_exec = prover
            .execute(
                circ.clone(),
                &input_macs,
                &input_bits,
                &gate_masks,
                &gate_macs,
            )
            .unwrap();
        let mut verifier_exec = verifier
            .execute(circ.clone(), &input_keys, &gate_keys)
            .unwrap();
        let mut consumer = verifier_exec.consumer();
        for adjust in prover_exec.iter() {
            consumer.next(adjust);
        }
        let (output_macs, output_bits) = prover_exec.finish().unwrap();
        let output_keys = verifier_exec.finish().unwrap();

        let bits = output_bits.iter().by_vals().collect::<Vec<_>>();
        assert_eq!(bits, vec![true, true]);
        for ((key, mac), bit) in output_keys.iter().zip(&output_macs).zip(&bits) {
            assert_eq!(key.auth(*bit, &delta), *mac);
        }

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
        let mut prover_transcript = Hasher::default();
        let mut verifier_transcript = Hasher::default();
        let uv = prover
            .check(&mut prover_transcript, &svole_choices, &svole_ev)
            .unwrap();
        verifier
            .check(&mut verifier_transcript, &svole_keys, uv)
            .unwrap();
    }
}

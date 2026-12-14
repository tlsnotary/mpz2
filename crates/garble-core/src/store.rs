//! Memory stores.

mod commitment;
mod evaluator;
mod garbler;

pub use commitment::{OutputCommitment, OutputCommitmentError};
pub use evaluator::{EvaluatorStore, EvaluatorStoreError};
pub use garbler::{GarblerStore, GarblerStoreError};

use blake3::Hash;
use mpz_core::bitvec::BitVec;
use mpz_memory_core::correlated::Mac;
use serde::{Deserialize, Serialize};

/// Flush message sent by the garbler.
#[derive(Debug, Serialize, Deserialize)]
#[serde(try_from = "validation::GarblerFlushUnchecked")]
pub struct GarblerFlush {
    /// MACs sent directly to the evaluator.
    macs: Vec<Mac>,
    /// Key bits for decoding.
    key_bits: BitVec,
    /// Output commitments sent for decoding.
    mac_commitments: Vec<OutputCommitment>,
}

impl GarblerFlush {
    /// Returns an empty garbler flush.
    ///
    /// Used when the garbler only expects the evaluator's MAC proof and has no
    /// data of its own to send.
    pub fn empty() -> Self {
        Self {
            macs: Vec::new(),
            key_bits: BitVec::new(),
            mac_commitments: Vec::new(),
        }
    }
}

/// Flush message sent by the evaluator.
#[derive(Debug, Serialize, Deserialize)]
pub struct EvaluatorFlush {
    /// Proof of MACs for decoding.
    mac_proof: Option<MacProof>,
}

impl EvaluatorFlush {
    /// Returns an empty evaluator flush.
    pub fn empty() -> Self {
        Self { mac_proof: None }
    }

    /// Returns whether this flush contains a MAC proof.
    pub fn has_proof(&self) -> bool {
        self.mac_proof.is_some()
    }
}

/// MAC proof sent from the evaluator to the garbler to prove
/// the output of a circuit.
#[derive(Debug, Serialize, Deserialize)]
pub struct MacProof {
    /// MAC pointer bits (`LSB(M)`).
    bits: BitVec,
    proof: Hash,
}

mod validation {
    use super::*;

    #[derive(Debug, Deserialize)]
    pub(super) struct GarblerFlushUnchecked {
        pub macs: Vec<Mac>,
        pub key_bits: BitVec,
        pub mac_commitments: Vec<OutputCommitment>,
    }

    impl TryFrom<GarblerFlushUnchecked> for GarblerFlush {
        type Error = String;

        fn try_from(value: GarblerFlushUnchecked) -> Result<Self, Self::Error> {
            let GarblerFlushUnchecked {
                macs,
                key_bits,
                mac_commitments,
            } = value;

            Ok(GarblerFlush {
                macs,
                key_bits,
                mac_commitments,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use mpz_core::{Block, bitvec::BitVec};
    use mpz_memory_core::{
        Array, Memory, MemoryExt, Slice, View, ViewExt,
        binary::U8,
        correlated::{Delta, Key, Mac},
    };
    use mpz_ot_core::ideal::cot::IdealCOT;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    fn stores() -> (GarblerStore<IdealCOT>, EvaluatorStore<IdealCOT>, Delta) {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);
        let cot = IdealCOT::new(delta.into_inner());

        (
            GarblerStore::new(rng.random(), delta, cot.clone()),
            EvaluatorStore::new(cot),
            delta,
        )
    }

    fn output_fixture(
        gb: &mut GarblerStore<IdealCOT>,
        ev: &mut EvaluatorStore<IdealCOT>,
        delta: &Delta,
        rng: &mut StdRng,
        value: &BitVec,
    ) -> (Slice, Slice, Vec<Key>, Vec<Mac>) {
        let keys = (0..value.len())
            .map(|_| rng.random::<Key>())
            .collect::<Vec<_>>();
        let macs = keys
            .iter()
            .zip(value.iter().by_vals())
            .map(|(key, bit)| key.auth(bit, delta))
            .collect::<Vec<_>>();

        let gb_slice = gb.alloc_output(value.len());
        let ev_slice = ev.alloc_output(value.len());

        gb.set_output(gb_slice, &keys).unwrap();
        ev.mark_output_preprocessed(ev_slice).unwrap();

        (gb_slice, ev_slice, keys, macs)
    }

    #[test]
    fn test_store_decode() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);
        let cot = IdealCOT::new(delta.into_inner());

        let mut gb = GarblerStore::new(rng.random(), delta, cot.clone());
        let mut ev = EvaluatorStore::new(cot);

        let val_a = [0u8; 16];
        let val_b = [42u8; 16];
        let val_c = [69u8; 16];

        let ref_a_gb: Array<U8, 16> = gb.alloc().unwrap();
        gb.mark_public(ref_a_gb).unwrap();
        let ref_b_gb: Array<U8, 16> = gb.alloc().unwrap();
        gb.mark_private(ref_b_gb).unwrap();
        let ref_c_gb: Array<U8, 16> = gb.alloc().unwrap();
        gb.mark_blind(ref_c_gb).unwrap();

        let ref_a_ev: Array<U8, 16> = ev.alloc().unwrap();
        ev.mark_public(ref_a_ev).unwrap();
        let ref_b_ev: Array<U8, 16> = ev.alloc().unwrap();
        ev.mark_blind(ref_b_ev).unwrap();
        let ref_c_ev: Array<U8, 16> = ev.alloc().unwrap();
        ev.mark_private(ref_c_ev).unwrap();

        gb.assign(ref_a_gb, val_a).unwrap();
        gb.assign(ref_b_gb, val_b).unwrap();

        ev.assign(ref_a_ev, val_a).unwrap();
        ev.assign(ref_c_ev, val_c).unwrap();

        gb.commit(ref_a_gb).unwrap();
        gb.commit(ref_b_gb).unwrap();
        gb.commit(ref_c_gb).unwrap();

        ev.commit(ref_a_ev).unwrap();
        ev.commit(ref_b_ev).unwrap();
        ev.commit(ref_c_ev).unwrap();

        assert!(gb.wants_flush());
        assert!(ev.wants_flush());

        let gen_flush = gb.send_flush().unwrap();
        let ev_flush = ev.send_flush().unwrap();

        gb.acquire_cot().flush().unwrap();

        gb.receive_flush(ev_flush).unwrap();
        ev.receive_flush(gen_flush).unwrap();

        let mut fut_a_gb = gb.decode(ref_a_gb).unwrap();
        let mut fut_b_gb = gb.decode(ref_b_gb).unwrap();
        let mut fut_c_gb = gb.decode(ref_c_gb).unwrap();

        let mut fut_a_ev = ev.decode(ref_a_ev).unwrap();
        let mut fut_b_ev = ev.decode(ref_b_ev).unwrap();
        let mut fut_c_ev = ev.decode(ref_c_ev).unwrap();

        assert!(gb.wants_flush());
        assert!(ev.wants_flush());

        let gen_flush = gb.send_flush().unwrap();
        let ev_flush = ev.send_flush().unwrap();

        gb.receive_flush(ev_flush).unwrap();
        ev.receive_flush(gen_flush).unwrap();

        let (val_a_gb, val_b_gb, val_c_gb) = (
            fut_a_gb.try_recv().unwrap().unwrap(),
            fut_b_gb.try_recv().unwrap().unwrap(),
            fut_c_gb.try_recv().unwrap().unwrap(),
        );

        let (val_a_ev, val_b_ev, val_c_ev) = (
            fut_a_ev.try_recv().unwrap().unwrap(),
            fut_b_ev.try_recv().unwrap().unwrap(),
            fut_c_ev.try_recv().unwrap().unwrap(),
        );

        assert_eq!(val_a_gb, val_a_ev);
        assert_eq!(val_b_gb, val_b_ev);
        assert_eq!(val_c_gb, val_c_ev);
        assert_eq!(val_a_gb, val_a);
        assert_eq!(val_b_gb, val_b);
        assert_eq!(val_c_gb, val_c);
    }

    // Tests that calling decode on a preprocessed output twice behaves
    // correctly.
    #[test]
    fn test_store_decode_preprocessed() {
        let mut rng = StdRng::seed_from_u64(0);
        let delta = Delta::random(&mut rng);
        let cot = IdealCOT::new(delta.into_inner());

        let mut gb = GarblerStore::new(rng.random(), delta, cot.clone());
        let mut ev = EvaluatorStore::new(cot);

        let ref_out_gb = gb.alloc_output(16);
        gb.set_output(ref_out_gb, &Key::from_blocks(vec![Block::ZERO; 16]))
            .unwrap();
        std::mem::drop(gb.decode_raw(ref_out_gb).unwrap());

        let ref_out_ev = ev.alloc_output(16);
        ev.mark_output_preprocessed(ref_out_ev).unwrap();
        std::mem::drop(ev.decode_raw(ref_out_ev).unwrap());

        assert!(gb.wants_flush());
        assert!(ev.wants_flush());
        assert!(!gb.flush_view().decode_commitments.is_empty());
        assert!(!ev.flush_view().decode_commitments.is_empty());

        let gen_flush = gb.send_flush().unwrap();
        assert_eq!(gen_flush.key_bits.len(), 16);
        assert_eq!(gen_flush.mac_commitments.len(), 16);
        let ev_flush = ev.send_flush().unwrap();

        gb.receive_flush(ev_flush).unwrap();
        ev.receive_flush(gen_flush).unwrap();

        std::mem::drop(gb.decode_raw(ref_out_gb).unwrap());
        std::mem::drop(ev.decode_raw(ref_out_ev).unwrap());

        // There should be nothing to flush, since the decoding info
        // has already been sent in the first flush.
        assert!(!gb.wants_flush() && !ev.wants_flush());
    }

    #[test]
    fn test_store_decode_inputs_send_no_output_commitments() {
        let (mut gb, mut ev, _delta) = stores();
        let value = BitVec::repeat(false, 16);

        let gb_slice = gb.alloc_raw(16).unwrap();
        let ev_slice = ev.alloc_raw(16).unwrap();
        gb.mark_private_raw(gb_slice).unwrap();
        ev.mark_blind_raw(ev_slice).unwrap();
        gb.assign_raw(gb_slice, value.clone()).unwrap();
        gb.commit_raw(gb_slice).unwrap();
        ev.commit_raw(ev_slice).unwrap();

        let gen_flush = gb.send_flush().unwrap();
        assert!(gen_flush.mac_commitments.is_empty());
        let ev_flush = ev.send_flush().unwrap();
        gb.receive_flush(ev_flush).unwrap();
        ev.receive_flush(gen_flush).unwrap();

        let mut gb_fut = gb.decode_raw(gb_slice).unwrap();
        let mut ev_fut = ev.decode_raw(ev_slice).unwrap();

        assert!(!gb.flush_view().decode_info.is_empty());
        assert!(gb.flush_view().decode_commitments.is_empty());
        assert!(!ev.flush_view().decode_info.is_empty());
        assert!(ev.flush_view().decode_commitments.is_empty());

        let gen_flush = gb.send_flush().unwrap();
        assert!(!gen_flush.key_bits.is_empty());
        assert!(gen_flush.mac_commitments.is_empty());
        let ev_flush = ev.send_flush().unwrap();

        gb.receive_flush(ev_flush).unwrap();
        ev.receive_flush(gen_flush).unwrap();

        assert_eq!(gb_fut.try_recv().unwrap().unwrap(), value);
        assert_eq!(ev_fut.try_recv().unwrap().unwrap(), value);
    }

    #[test]
    fn test_store_output_commitment_roundtrip() {
        let (mut gb, mut ev, delta) = stores();
        let mut rng = StdRng::seed_from_u64(2);
        let value = BitVec::from_iter((0..16).map(|i| i % 2 == 0));

        let (gb_out, ev_out, _keys, macs) =
            output_fixture(&mut gb, &mut ev, &delta, &mut rng, &value);

        let mut gb_fut = gb.decode_raw(gb_out).unwrap();
        let mut ev_fut = ev.decode_raw(ev_out).unwrap();

        assert!(!gb.flush_view().decode_info.is_empty());
        assert!(!gb.flush_view().decode_commitments.is_empty());
        assert!(gb.flush_view().has_garbler_payload());
        assert!(!gb.flush_view().expects_mac_proof());

        // First round: garbler sends key bits and output commitments.
        let gen_flush = gb.send_flush().unwrap();
        assert_eq!(gen_flush.key_bits.len(), 16);
        assert_eq!(gen_flush.mac_commitments.len(), 16);
        assert!(gen_flush.macs.is_empty());

        let ev_flush = ev.send_flush().unwrap();
        assert!(!ev_flush.has_proof());
        gb.receive_flush(ev_flush).unwrap();
        ev.receive_flush(gen_flush).unwrap();

        gb.mark_output_complete(gb_out).unwrap();
        ev.set_output(ev_out, &macs).unwrap();

        // Second round: proof-only flush, no new commitments.
        assert!(!gb.flush_view().has_garbler_payload());
        assert!(gb.flush_view().decode_commitments.is_empty());
        assert!(gb.flush_view().expects_mac_proof());

        let gen_flush = gb.send_flush().unwrap();
        assert!(gen_flush.macs.is_empty());
        assert!(gen_flush.key_bits.is_empty());
        assert!(gen_flush.mac_commitments.is_empty());

        let ev_flush = ev.send_flush().unwrap();
        assert!(ev_flush.has_proof());

        gb.receive_flush(ev_flush).unwrap();
        ev.receive_flush(gen_flush).unwrap();

        assert_eq!(gb_fut.try_recv().unwrap().unwrap(), value);
        assert_eq!(ev_fut.try_recv().unwrap().unwrap(), value);
    }

    #[test]
    fn test_store_output_commitment_count_mismatch() {
        let (mut gb, mut ev, delta) = stores();
        let mut rng = StdRng::seed_from_u64(3);
        let value = BitVec::repeat(false, 16);

        let (gb_out, ev_out, _keys, _macs) =
            output_fixture(&mut gb, &mut ev, &delta, &mut rng, &value);

        let _gb_fut = gb.decode_raw(gb_out).unwrap();
        let _ev_fut = ev.decode_raw(ev_out).unwrap();

        let mut gen_flush = gb.send_flush().unwrap();
        gen_flush.mac_commitments.pop();
        let _ev_flush = ev.send_flush().unwrap();

        let err = ev.receive_flush(gen_flush).unwrap_err();
        assert!(
            err.to_string()
                .contains("incorrect number of output commitments"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_receive_flush_rejects_invalid_output_commitment() {
        let (mut gb, mut ev, delta) = stores();
        let mut rng = StdRng::seed_from_u64(4);
        let value = BitVec::repeat(false, 16);

        let (gb_out, ev_out, keys, macs) =
            output_fixture(&mut gb, &mut ev, &delta, &mut rng, &value);

        let _gb_fut = gb.decode_raw(gb_out).unwrap();
        let _ev_fut = ev.decode_raw(ev_out).unwrap();
        ev.set_output(ev_out, &macs).unwrap();

        let mut gen_flush = gb.send_flush().unwrap();
        gen_flush.mac_commitments[0] = OutputCommitment::new(999, &keys[0], &delta);
        let _ev_flush = ev.send_flush().unwrap();

        let err = ev.receive_flush(gen_flush).unwrap_err();
        assert!(
            err.to_string().contains("invalid output commitment"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_set_output_rejects_invalid_mac_for_received_commitment() {
        let (mut gb, mut ev, delta) = stores();
        let mut rng = StdRng::seed_from_u64(5);
        let value = BitVec::repeat(false, 16);

        let (gb_out, ev_out, _keys, mut macs) =
            output_fixture(&mut gb, &mut ev, &delta, &mut rng, &value);

        let _gb_fut = gb.decode_raw(gb_out).unwrap();
        let _ev_fut = ev.decode_raw(ev_out).unwrap();

        let gen_flush = gb.send_flush().unwrap();
        let _ev_flush = ev.send_flush().unwrap();
        ev.receive_flush(gen_flush).unwrap();

        let pointer = macs[0].pointer();
        macs[0].set_pointer(!pointer);
        let err = ev.set_output(ev_out, &macs).unwrap_err();
        assert!(
            err.to_string().contains("invalid output commitment"),
            "unexpected error: {err}"
        );
    }
}

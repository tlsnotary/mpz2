//! Test fixtures and scripted peers.
//!
//! The mocks drive the opposite role by hand so tests can send or omit
//! individual protocol messages.

use std::sync::Arc;

use mpz_circuits::Circuit;
use mpz_common::Context;
use mpz_core::Block;
use mpz_garble_core::GarbledCircuit;
use mpz_memory_core::correlated::{Delta, Key};
use mpz_ot::ideal::cot::{IdealCOTReceiver, IdealCOTSender, ideal_cot};
use rand::{SeedableRng, rngs::StdRng};
use serio::{SinkExt, stream::IoStreamExt};

use super::{Evaluator, Garbler, link::OutputLinkLabel};

/// Returns a deterministic delta.
pub(crate) fn delta() -> Delta {
    Delta::random(&mut StdRng::seed_from_u64(0))
}

/// Returns a garbler with an ideal COT sender.
pub(crate) fn garbler() -> Garbler<IdealCOTSender> {
    let delta = delta();
    let (cot, _) = ideal_cot(delta.into_inner());
    Garbler::new(cot, [0u8; 16], delta)
}

/// Returns an evaluator with an ideal COT receiver.
pub(crate) fn evaluator() -> Evaluator<IdealCOTReceiver> {
    let delta = delta();
    let (_, cot) = ideal_cot(delta.into_inner());
    Evaluator::new(cot)
}

/// Scripted garbler peer, used to drive an [`Evaluator`] by hand.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MockGarbler {
    delta: Delta,
}

impl MockGarbler {
    /// Creates a new mock garbler.
    pub(crate) fn new(delta: Delta) -> Self {
        Self { delta }
    }

    /// Sends a garbled circuit for `circ`.
    ///
    /// Arbitrary input keys are used, so the resulting circuit is only useful
    /// to exercise the receiving side's framing and validation.
    pub(crate) async fn send_circuit(
        &self,
        ctx: &mut Context,
        circ: Arc<Circuit>,
    ) -> Result<(), crate::garbler::GarblerError> {
        let keys = Key::from_blocks(vec![Block::ZERO; circ.inputs().len()]);
        crate::garbler::generate(ctx, circ, self.delta, &keys).await?;

        Ok(())
    }

    /// Sends a link label containing `len` blocks.
    ///
    /// `len` is not validated against any output, so tests can send labels of
    /// the wrong length.
    pub(crate) async fn send_link_label(&self, ctx: &mut Context, len: usize) {
        let blocks = vec![Block::ZERO; len];
        let label = OutputLinkLabel::link(&blocks, &blocks).expect("lengths match");

        ctx.io_mut().send(label).await.unwrap();
    }
}

/// Scripted evaluator peer, used to drive a [`Garbler`] by hand.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct MockEvaluator;

impl MockEvaluator {
    /// Creates a new mock evaluator.
    pub(crate) fn new() -> Self {
        Self
    }

    /// Receives the garbled circuit the garbler sends for `circ`.
    pub(crate) async fn receive_circuit(
        &self,
        ctx: &mut Context,
        circ: &Circuit,
    ) -> Result<GarbledCircuit, crate::evaluator::EvaluatorError> {
        crate::evaluator::receive_garbled_circuit(ctx, circ).await
    }

    /// Receives a link label sent by the garbler.
    pub(crate) async fn receive_link_label(&self, ctx: &mut Context) -> OutputLinkLabel {
        ctx.io_mut().expect_next().await.unwrap()
    }
}

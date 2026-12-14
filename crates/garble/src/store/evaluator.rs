use async_trait::async_trait;
use mpz_common::{Context, ContextError, Flush};
use mpz_core::{Block, bitvec::BitVec};
use mpz_garble_core::{
    Mac,
    store::{EvaluatorStore as Core, EvaluatorStoreError as CoreError, GarblerFlush},
};
use mpz_memory_core::{DecodeFuture, Memory, Slice, View, binary::Binary};
use mpz_ot::cot::COTReceiver;
use serio::{SinkExt, stream::IoStreamExt};
use tokio::sync::OwnedMutexGuard;

type Error = EvaluatorStoreError;
type Result<T, E = Error> = core::result::Result<T, E>;

#[derive(Debug)]
pub(crate) struct EvaluatorStore<COT> {
    core: Core<COT>,
}

impl<COT> EvaluatorStore<COT> {
    /// Creates a new evaluator store.
    pub(crate) fn new(cot: COT) -> Self {
        Self {
            core: Core::new(cot),
        }
    }

    /// Returns a lock on the COT receiver.
    pub(crate) fn acquire_cot(&self) -> OwnedMutexGuard<COT> {
        self.core.acquire_cot()
    }

    pub(crate) fn try_get_macs(&self, slice: Slice) -> Result<&[Mac], Error> {
        self.core.try_get_macs(slice).map_err(Error::from)
    }

    pub(crate) fn alloc_output(&mut self, size: usize) -> Slice {
        self.core.alloc_output(size)
    }

    pub(crate) fn mark_output_preprocessed(&mut self, slice: Slice) -> Result<(), Error> {
        self.core
            .mark_output_preprocessed(slice)
            .map_err(Error::from)
    }

    pub(crate) fn set_output(&mut self, slice: Slice, macs: &[Mac]) -> Result<(), Error> {
        self.core.set_output(slice, macs).map_err(Error::from)
    }

    pub(crate) fn flush_decode(&mut self) -> Result<(), Error> {
        self.core.flush_decode().map_err(Error::from)
    }
}

impl<COT> Memory<Binary> for EvaluatorStore<COT> {
    type Error = Error;

    fn is_alloc_raw(&self, slice: Slice) -> bool {
        self.core.is_alloc_raw(slice)
    }

    fn alloc_raw(&mut self, size: usize) -> Result<Slice, Self::Error> {
        self.core.alloc_raw(size).map_err(Error::from)
    }

    fn is_assigned_raw(&self, slice: Slice) -> bool {
        self.core.is_assigned_raw(slice)
    }

    fn assign_raw(&mut self, slice: Slice, data: BitVec) -> Result<(), Self::Error> {
        self.core.assign_raw(slice, data).map_err(Error::from)
    }

    fn is_committed_raw(&self, slice: Slice) -> bool {
        self.core.is_committed_raw(slice)
    }

    fn commit_raw(&mut self, slice: Slice) -> Result<(), Self::Error> {
        self.core.commit_raw(slice).map_err(Error::from)
    }

    fn get_raw(&self, slice: Slice) -> Result<Option<BitVec>, Self::Error> {
        self.core.get_raw(slice).map_err(Error::from)
    }

    fn decode_raw(&mut self, slice: Slice) -> Result<DecodeFuture<BitVec>, Self::Error> {
        self.core.decode_raw(slice).map_err(Error::from)
    }
}

impl<COT> View<Binary> for EvaluatorStore<COT>
where
    COT: COTReceiver<bool, Block>,
{
    type Error = Error;

    fn mark_public_raw(&mut self, slice: Slice) -> Result<(), Self::Error> {
        self.core.mark_public_raw(slice).map_err(Error::from)
    }

    fn mark_private_raw(&mut self, slice: Slice) -> Result<(), Self::Error> {
        self.core.mark_private_raw(slice).map_err(Error::from)
    }

    fn mark_blind_raw(&mut self, slice: Slice) -> Result<(), Self::Error> {
        self.core.mark_blind_raw(slice).map_err(Error::from)
    }
}

#[async_trait]
impl<COT> Flush for EvaluatorStore<COT>
where
    COT: COTReceiver<bool, Block> + Flush + Send + 'static,
    COT::Future: Send + 'static,
{
    type Error = Error;

    fn wants_flush(&self) -> bool {
        self.core.wants_flush()
    }

    async fn flush(&mut self, ctx: &mut Context) -> Result<(), Self::Error> {
        while self.core.wants_flush() {
            // Build our reply first (the MAC proof), but only send it after the
            // garbler's flush has been received and its MACs verified.
            let expect_garbler_flush = self.core.flush_view().has_garbler_payload();
            let flush = self.core.send_flush()?;
            let send_response = flush.has_proof();
            let flush_size = self.core.flush_view().evaluator_flush_size();
            let expected_size = self.core.flush_view().garbler_flush_size();
            let mut cot = self.core.acquire_cot();

            // Receive the garbler flush concurrently with the COT flush. Both
            // must complete before verification, since `receive_flush` needs
            // the COT output to be ready. If the garbler has no payload, it
            // sends no message and we complete the round locally.
            let (garbler_flush, ()) = ctx
                .try_join(
                    move |ctx| {
                        Box::pin(async move {
                            if !expect_garbler_flush {
                                return Ok::<_, Error>(GarblerFlush::empty());
                            }

                            // Adjust the limit to expected size.
                            let limit = ctx.io().limit().max(expected_size);
                            ctx.io_mut()
                                .with_limit(limit)
                                .expect_next()
                                .await
                                .map_err(Error::from)
                        })
                    },
                    move |ctx| Box::pin(async move { cot.flush(ctx).await.map_err(Error::cot) }),
                )
                .await??;

            // Verify the garbler's MACs and commitments before revealing our
            // MAC proof.
            self.core.receive_flush(garbler_flush)?;

            if send_response {
                ctx.io_mut()
                    .with_limit(flush_size)
                    .send(flush)
                    .await
                    .map_err(Error::from)?;
            }
        }

        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub(crate) struct EvaluatorStoreError(#[from] ErrorRepr);

impl EvaluatorStoreError {
    fn cot<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    {
        Self(ErrorRepr::Cot(err.into()))
    }
}

#[derive(Debug, thiserror::Error)]
enum ErrorRepr {
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("COT error: {0}")]
    Cot(Box<dyn std::error::Error + Send + Sync + 'static>),
    #[error("context error: {0}")]
    Context(#[from] ContextError),
}

impl From<CoreError> for EvaluatorStoreError {
    fn from(value: CoreError) -> Self {
        EvaluatorStoreError(ErrorRepr::Core(value))
    }
}

impl From<std::io::Error> for EvaluatorStoreError {
    fn from(value: std::io::Error) -> Self {
        EvaluatorStoreError(ErrorRepr::Io(value))
    }
}

impl From<ContextError> for EvaluatorStoreError {
    fn from(value: ContextError) -> Self {
        EvaluatorStoreError(ErrorRepr::Context(value))
    }
}

#[cfg(test)]
mod tests {
    use mpz_common::{
        Flush,
        context::{recording_st_context, test_st_context},
    };
    use mpz_garble_core::Delta;
    use mpz_memory_core::{Memory, View};
    use rand::{SeedableRng, rngs::StdRng};
    use serio::codec::{Bincode, Serializer};

    use super::*;
    use crate::store::GarblerStore;

    #[tokio::test]
    async fn payload_only_flush_sends_no_evaluator_message() {
        let delta = Delta::random(&mut StdRng::seed_from_u64(0));
        let (cot_gb, cot_ev) = mpz_ot::ideal::cot::ideal_cot(delta.into_inner());
        let mut gb = GarblerStore::new([0u8; 16], delta, cot_gb);
        let mut store = EvaluatorStore::new(cot_ev);

        // ctx_ev writes are recorded, so we can see whether the evaluator sent
        // any bytes back to the garbler.
        let (mut ctx_gb, mut ctx_ev, recorded) = recording_st_context(1024 * 1024);

        // Garbler input received directly as a MAC by the evaluator.
        let gb_in = gb.alloc_raw(16).unwrap();
        let ev_in = store.alloc_raw(16).unwrap();
        gb.mark_private_raw(gb_in).unwrap();
        store.mark_blind_raw(ev_in).unwrap();
        gb.assign_raw(gb_in, BitVec::repeat(false, 16)).unwrap();
        gb.commit_raw(gb_in).unwrap();
        store.commit_raw(ev_in).unwrap();

        assert!(gb.wants_flush());
        assert!(store.wants_flush());

        let (gb_res, ev_res) = futures::join!(gb.flush(&mut ctx_gb), store.flush(&mut ctx_ev));
        gb_res.unwrap();
        ev_res.unwrap();

        assert!(
            recorded.lock().unwrap().is_empty(),
            "evaluator sent bytes in a payload-only flush"
        );
    }

    #[tokio::test]
    async fn flush_size_estimate_covers_message() {
        let delta = Delta::random(&mut StdRng::seed_from_u64(0));
        let (cot_gb, cot_ev) = mpz_ot::ideal::cot::ideal_cot(delta.into_inner());
        let mut gb = GarblerStore::new([0u8; 16], delta, cot_gb);
        let mut store = EvaluatorStore::new(cot_ev);
        let (mut ctx_gb, mut ctx_ev) = test_st_context(8);

        // A private input of the evaluator: the evaluator decodes it later,
        // which makes it prove MACs without sending any decode info.
        let gb_input = gb.alloc_raw(128 * 1024).unwrap();
        let input = store.alloc_raw(128 * 1024).unwrap();
        gb.mark_blind_raw(gb_input).unwrap();
        store.mark_private_raw(input).unwrap();
        store
            .assign_raw(input, BitVec::repeat(false, input.len()))
            .unwrap();
        gb.commit_raw(gb_input).unwrap();
        store.commit_raw(input).unwrap();

        // Exchange the MACs for the input.
        let (gb_res, ev_res) = futures::join!(gb.flush(&mut ctx_gb), store.flush(&mut ctx_ev));
        gb_res.unwrap();
        ev_res.unwrap();

        drop(store.decode_raw(input).unwrap());

        assert!(store.core.wants_flush());

        let flush = store.core.send_flush().unwrap();
        let estimate = store.core.flush_view().evaluator_flush_size();
        let actual = Bincode.serialize(&flush).unwrap().len();

        assert!(
            estimate >= actual,
            "estimate={estimate} does not cover message size={actual}"
        );
    }
}

use async_trait::async_trait;
use mpz_common::{Context, ContextError, Flush};
use mpz_core::{Block, bitvec::BitVec};
use mpz_garble_core::{
    Delta, Key,
    store::{EvaluatorFlush, GarblerStore as Core, GarblerStoreError as CoreError},
};
use mpz_memory_core::{DecodeFuture, Memory, Slice, View, binary::Binary};
use mpz_ot::cot::COTSender;
use serio::{SinkExt, stream::IoStreamExt};
use tokio::sync::OwnedMutexGuard;

type Error = GarblerStoreError;

#[derive(Debug)]
pub(crate) struct GarblerStore<COT> {
    core: Core<COT>,
}

impl<COT> GarblerStore<COT> {
    /// Creates a new garbler store.
    pub(crate) fn new(seed: [u8; 16], delta: Delta, cot: COT) -> Self {
        Self {
            core: Core::new(seed, delta, cot),
        }
    }

    pub(crate) fn delta(&self) -> &Delta {
        self.core.delta()
    }

    /// Returns a lock on the COT sender.
    pub(crate) fn acquire_cot(&self) -> OwnedMutexGuard<COT> {
        self.core.acquire_cot()
    }

    pub(crate) fn is_set_keys(&self, slice: Slice) -> bool {
        self.core.is_set_keys(slice)
    }

    pub(crate) fn is_output(&self, slice: Slice) -> bool {
        self.core.is_output(slice)
    }

    pub(crate) fn sample_keys(&mut self, len: usize) -> Vec<Key> {
        self.core.sample_keys(len)
    }

    pub(crate) fn set_output_keys(&mut self, slice: Slice, keys: &[Key]) -> Result<(), Error> {
        self.core.set_output_keys(slice, keys).map_err(Error::from)
    }

    pub(crate) fn mark_output_preprocessed(&mut self, slice: Slice) -> Result<(), Error> {
        self.core
            .mark_output_preprocessed(slice)
            .map_err(Error::from)
    }

    pub(crate) fn try_get_keys(&self, slice: Slice) -> Result<&[Key], Error> {
        self.core.try_get_keys(slice).map_err(Error::from)
    }

    pub(crate) fn alloc_output(&mut self, size: usize) -> Slice {
        self.core.alloc_output(size)
    }

    pub(crate) fn mark_output_complete(&mut self, slice: Slice) -> Result<(), Error> {
        self.core.mark_output_complete(slice).map_err(Error::from)
    }

    pub(crate) fn set_output(&mut self, slice: Slice, keys: &[Key]) -> Result<(), Error> {
        self.core.set_output(slice, keys).map_err(Error::from)
    }
}

impl<COT> Memory<Binary> for GarblerStore<COT> {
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

impl<COT> View<Binary> for GarblerStore<COT>
where
    COT: COTSender<Block>,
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
impl<COT> Flush for GarblerStore<COT>
where
    COT: COTSender<Block> + Flush + Send + 'static,
{
    type Error = Error;

    fn wants_flush(&self) -> bool {
        self.core.wants_flush()
    }

    async fn flush(&mut self, ctx: &mut Context) -> Result<(), Self::Error> {
        while self.core.wants_flush() {
            // The garbler only sends a message if it has data to send; it may
            // still expect the evaluator's MAC proof.
            let send_flush = self.core.flush_view().has_garbler_payload();
            let expect_response = self.core.flush_view().expects_mac_proof();
            let flush = self.core.send_flush()?;
            let mut cot = self.core.acquire_cot();

            let flush_size = self.core.flush_view().garbler_flush_size();
            let expected_size = self.core.flush_view().evaluator_flush_size();
            ctx.try_join(
                move |ctx| {
                    Box::pin(async move {
                        if send_flush {
                            ctx.io_mut().with_limit(flush_size).send(flush).await?;
                        }
                        Ok::<_, Error>(())
                    })
                },
                move |ctx| Box::pin(async move { cot.flush(ctx).await.map_err(Error::cot) }),
            )
            .await??;

            // The response is read on the parent stream, matching the stream
            // the evaluator uses to send it after verification.
            let response = if expect_response {
                // Adjust the limit to expected size.
                let limit = ctx.io().limit().max(expected_size);
                ctx.io_mut()
                    .with_limit(limit)
                    .expect_next()
                    .await
                    .map_err(Error::from)?
            } else {
                EvaluatorFlush::empty()
            };

            self.core.receive_flush(response)?;
        }

        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub(crate) struct GarblerStoreError(#[from] ErrorRepr);

impl GarblerStoreError {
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

impl From<CoreError> for GarblerStoreError {
    fn from(value: CoreError) -> Self {
        GarblerStoreError(ErrorRepr::Core(value))
    }
}

impl From<std::io::Error> for GarblerStoreError {
    fn from(value: std::io::Error) -> Self {
        GarblerStoreError(ErrorRepr::Io(value))
    }
}

impl From<ContextError> for GarblerStoreError {
    fn from(value: ContextError) -> Self {
        GarblerStoreError(ErrorRepr::Context(value))
    }
}

#[cfg(test)]
mod tests {
    use mpz_common::context::recording_st_context;
    use mpz_memory_core::{Memory, View};
    use rand::{SeedableRng, rngs::StdRng};
    use serio::codec::{Bincode, Serializer};

    use super::*;
    use crate::store::EvaluatorStore;

    #[tokio::test]
    async fn proof_only_flush_sends_no_garbler_message() {
        let delta = Delta::random(&mut StdRng::seed_from_u64(0));
        let (cot_gb, cot_ev) = mpz_ot::ideal::cot::ideal_cot(delta.into_inner());
        let mut gb = GarblerStore::new([0u8; 16], delta, cot_gb);
        let mut ev = EvaluatorStore::new(cot_ev);

        // ctx_gb writes are recorded, so we can see whether the garbler sent
        // any bytes to the evaluator.
        let (mut ctx_ev, mut ctx_gb, recorded) = recording_st_context(1024 * 1024);

        // Evaluator input, decoded by the garbler.
        let gb_in = gb.alloc_raw(16).unwrap();
        let ev_in = ev.alloc_raw(16).unwrap();
        gb.mark_blind_raw(gb_in).unwrap();
        ev.mark_private_raw(ev_in).unwrap();
        ev.assign_raw(ev_in, BitVec::repeat(false, 16)).unwrap();
        gb.commit_raw(gb_in).unwrap();
        ev.commit_raw(ev_in).unwrap();

        let (gb_res, ev_res) = futures::join!(gb.flush(&mut ctx_gb), ev.flush(&mut ctx_ev));
        gb_res.unwrap();
        ev_res.unwrap();

        let mut gb_fut = gb.decode_raw(gb_in).unwrap();
        let mut ev_fut = ev.decode_raw(ev_in).unwrap();
        assert!(gb.wants_flush());
        assert!(ev.wants_flush());

        recorded.lock().unwrap().clear();
        let (gb_res, ev_res) = futures::join!(gb.flush(&mut ctx_gb), ev.flush(&mut ctx_ev));
        gb_res.unwrap();
        ev_res.unwrap();

        assert!(
            recorded.lock().unwrap().is_empty(),
            "garbler sent bytes in a proof-only flush"
        );
        assert_eq!(
            gb_fut.try_recv().unwrap().unwrap(),
            BitVec::repeat(false, 16)
        );
        assert_eq!(
            ev_fut.try_recv().unwrap().unwrap(),
            BitVec::repeat(false, 16)
        );
    }

    #[test]
    fn flush_size_estimate_covers_message() {
        let delta = Delta::random(&mut StdRng::seed_from_u64(0));
        let (cot, _) = mpz_ot::ideal::cot::ideal_cot(delta.into_inner());
        let mut store = GarblerStore::new([0u8; 16], delta, cot);

        // Decoding an output makes the store send decode info and MAC
        // commitments to the evaluator.
        let output = store.alloc_output(128 * 1024);
        store.mark_output_preprocessed(output).unwrap();
        let keys = store.sample_keys(output.len());
        store.set_output(output, &keys).unwrap();
        drop(store.decode_raw(output).unwrap());

        assert!(store.core.wants_flush());

        let flush = store.core.send_flush().unwrap();
        let estimate = store.core.flush_view().garbler_flush_size();
        let actual = Bincode.serialize(&flush).unwrap().len();

        assert!(
            estimate >= actual,
            "estimate={estimate} does not cover message size={actual}"
        );
    }
}

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex;

use mpz_common::{Context, Flush};
use mpz_core::{Block, bitvec::BitVec};
use mpz_garble_core::GarblerOutput;
use mpz_memory_core::{
    DecodeFuture, Memory, Slice, View,
    binary::Binary,
    correlated::{Delta, Key},
};
use mpz_ot::cot::COTSender;
use mpz_vm_core::{Call, CallError, Callable, Execute, Result, VmError};
use serio::SinkExt;

use crate::{
    protocol::semihonest::{
        deps::Dependencies,
        link::{LinkError, OutputLinkLabel, OutputLinks},
        take_preprocess_calls,
    },
    store::GarblerStore,
};

/// Semi-honest garbler.
#[derive(Debug)]
pub struct Garbler<COT> {
    store: Arc<Mutex<GarblerStore<COT>>>,
    links: Arc<Mutex<OutputLinks>>,
    deps: Dependencies,
    call_stack: Vec<(Call, Slice)>,
    preprocessed: Vec<(Vec<Slice>, Slice)>,
    /// Test-only fault injection: corrupt link labels before sending them.
    #[cfg(test)]
    corrupt_link_label: bool,
}

impl<COT> Garbler<COT> {
    /// Creates a new garbler.
    pub fn new(cot: COT, seed: [u8; 16], delta: Delta) -> Self {
        Self {
            store: Arc::new(Mutex::new(GarblerStore::new(seed, delta, cot))),
            links: Arc::new(Mutex::new(OutputLinks::default())),
            deps: Dependencies::default(),
            call_stack: Vec::new(),
            preprocessed: Vec::new(),
            #[cfg(test)]
            corrupt_link_label: false,
        }
    }

    /// Corrupts the link labels sent by this garbler.
    ///
    /// Test-only fault injection for checking that a wrong label produces a
    /// wrong result on the evaluator side.
    #[cfg(test)]
    pub(crate) fn set_corrupt_link_label(&mut self, corrupt: bool) {
        self.corrupt_link_label = corrupt;
    }

    fn push_call(&mut self, call: Call, output: Slice) -> Result<()> {
        // `output` is validated by the callers: `call_raw` allocates a fresh
        // output, and `call_with_output_raw` checks adopted outputs.
        self.deps
            .record(&call, output)
            .map_err(|()| VmError::call(CallError::CyclicOutput))?;

        let mut store = self.store.try_lock().unwrap();
        let mut links = self.links.try_lock().unwrap();

        // Seed any explicitly allocated output which is used as a call input
        // before its producer has been submitted.
        for input in call.inputs() {
            seed_if_future(&mut links, &mut store, *input)?;
        }

        drop(store);
        drop(links);
        self.call_stack.push((call, output));

        Ok(())
    }

    fn take_execute_calls(&mut self) -> Vec<(Call, Slice)> {
        let store = self.store.try_lock().unwrap();
        self.call_stack
            .extract_if(.., |(call, _)| {
                call.inputs()
                    .iter()
                    .all(|slice| store.is_committed_raw(*slice))
            })
            .collect()
    }

    // Marks the outputs of preprocessed calls as executed.
    fn mark_executed(&mut self) -> Result<()> {
        let mut store = self.store.try_lock().unwrap();
        loop {
            let outputs = self
                .preprocessed
                .extract_if(.., |(inputs, _)| {
                    inputs.iter().all(|input| store.is_committed_raw(*input))
                })
                .map(|(_, output)| output)
                .collect::<Vec<_>>();

            if outputs.is_empty() {
                break;
            }

            for output in outputs {
                store
                    .mark_output_complete(output)
                    .map_err(VmError::memory)?;
            }
        }

        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn store(&self) -> Arc<Mutex<GarblerStore<COT>>> {
        self.store.clone()
    }
}

impl<COT> Memory<Binary> for Garbler<COT> {
    type Error = VmError;

    fn is_alloc_raw(&self, slice: Slice) -> bool {
        self.store.try_lock().unwrap().is_alloc_raw(slice)
    }

    fn alloc_raw(&mut self, size: usize) -> Result<Slice> {
        self.store
            .try_lock()
            .unwrap()
            .alloc_raw(size)
            .map_err(VmError::memory)
    }

    fn is_assigned_raw(&self, slice: Slice) -> bool {
        self.store.try_lock().unwrap().is_assigned_raw(slice)
    }

    fn assign_raw(&mut self, slice: Slice, value: BitVec) -> Result<()> {
        self.store
            .try_lock()
            .unwrap()
            .assign_raw(slice, value)
            .map_err(VmError::memory)
    }

    fn is_committed_raw(&self, slice: Slice) -> bool {
        self.store.try_lock().unwrap().is_committed_raw(slice)
    }

    fn commit_raw(&mut self, slice: Slice) -> Result<()> {
        self.store
            .try_lock()
            .unwrap()
            .commit_raw(slice)
            .map_err(VmError::memory)
    }

    fn get_raw(&self, slice: Slice) -> Result<Option<BitVec>> {
        self.store
            .try_lock()
            .unwrap()
            .get_raw(slice)
            .map_err(VmError::memory)
    }

    fn decode_raw(&mut self, slice: Slice) -> Result<DecodeFuture<BitVec>> {
        // Allocated outputs are supposed to be intermediate circuit values
        // and must never be decoded. They are tracked for the protocol
        // lifetime, including after they become ready.
        if self.links.try_lock().unwrap().is_allocated(slice) {
            return Err(VmError::memory(LinkError::NotDecodable(slice)));
        }

        self.store
            .try_lock()
            .unwrap()
            .decode_raw(slice)
            .map_err(VmError::memory)
    }
}

impl<COT> View<Binary> for Garbler<COT>
where
    COT: COTSender<Block>,
{
    type Error = VmError;

    fn mark_public_raw(&mut self, slice: Slice) -> Result<()> {
        self.store
            .try_lock()
            .unwrap()
            .mark_public_raw(slice)
            .map_err(VmError::view)
    }

    fn mark_private_raw(&mut self, slice: Slice) -> Result<()> {
        self.store
            .try_lock()
            .unwrap()
            .mark_private_raw(slice)
            .map_err(VmError::view)
    }

    fn mark_blind_raw(&mut self, slice: Slice) -> Result<()> {
        self.store
            .try_lock()
            .unwrap()
            .mark_blind_raw(slice)
            .map_err(VmError::view)
    }
}

impl<COT> Callable<Binary> for Garbler<COT> {
    fn call_raw(&mut self, call: Call) -> Result<Slice> {
        let output = self
            .store
            .try_lock()
            .unwrap()
            .alloc_output(call.circ().outputs().len());
        self.push_call(call, output)?;
        Ok(output)
    }

    fn alloc_output_raw(&mut self, size: usize) -> Result<Slice> {
        if size == 0 {
            return Err(VmError::call(CallError::EmptyOutput));
        }

        let output = self.store.try_lock().unwrap().alloc_output(size);
        let mut links = self.links.try_lock().unwrap();
        links.mark_allocated(output);
        links.mark_future(output);
        drop(links);
        self.deps.track_linked(output.to_range());
        Ok(output)
    }

    fn call_with_output_raw(&mut self, call: Call, output: Slice) -> Result<()> {
        if call.circ().outputs().len() != output.len() {
            return Err(VmError::call(CallError::OutputLength {
                expected: call.circ().outputs().len(),
                actual: output.len(),
            }));
        }

        if !self.store.try_lock().unwrap().is_output(output) {
            return Err(VmError::call(CallError::NotOutput));
        }

        // Garbling-only invariant: `output` must already be an input to an
        // earlier call, which fixes its labels so the produced ones can be
        // linked to them.
        let links = self.links.try_lock().unwrap();
        links.check_slice(output).map_err(VmError::call)?;
        if !links.is_pending(output) {
            return Err(VmError::call(LinkError::NotPending(output)));
        }
        drop(links);

        if self
            .call_stack
            .iter()
            .any(|(_, pending)| *pending == output)
        {
            // An output is the result of exactly one call; a second producer
            // would make the dependency graph ambiguous.
            return Err(VmError::call(CallError::DuplicateOutput));
        }

        self.push_call(call, output)
    }
}

#[async_trait]
impl<COT> Execute for Garbler<COT>
where
    COT: COTSender<Block> + Flush + Send + 'static,
{
    fn wants_flush(&self) -> bool {
        self.store.try_lock().unwrap().wants_flush()
    }

    async fn flush(&mut self, ctx: &mut Context) -> Result<()> {
        let mut store = self.store.try_lock().unwrap();
        if store.wants_flush() {
            store.flush(ctx).await.map_err(VmError::memory)?;
        }

        Ok(())
    }

    fn wants_preprocess(&self) -> bool {
        let store = self.store.try_lock().unwrap();
        self.call_stack
            .iter()
            .any(|(call, _)| call.inputs().iter().all(|slice| store.is_set_keys(*slice)))
    }

    async fn preprocess(&mut self, ctx: &mut Context) -> Result<()> {
        let (delta, mut cot) = {
            let store = self.store.try_lock().unwrap();
            (*store.delta(), store.acquire_cot())
        };

        let mut call_stack = std::mem::take(&mut self.call_stack);
        let store = self.store.clone();
        let links = self.links.clone();
        #[cfg(test)]
        let corrupt_link_label = self.corrupt_link_label;

        // All calls will be added to preprocessed once preprocessing completes.
        let mut preprocessed = call_stack
            .iter()
            .map(|(call, output)| (call.inputs().to_vec(), *output))
            .collect::<Vec<_>>();

        ctx.try_join(
            move |ctx| {
                Box::pin(async move {
                    // This flush is primarily intended to perform OT setup
                    // concurrently with preprocessing.
                    cot.flush(ctx).await.map_err(VmError::execute)
                })
            },
            move |ctx| {
                Box::pin(async move {
                    while !call_stack.is_empty() {
                        let calls = take_preprocess_calls(&mut call_stack);

                        // There must be at least one call ready for
                        // preprocessing in a non-empty
                        // call stack.
                        debug_assert!(!calls.is_empty());

                        let store = store.clone();
                        let links = links.clone();
                        let outputs = ctx
                            .map(
                                calls,
                                move |ctx: &mut Context, (call, output): (Call, Slice)| {
                                    let store = store.clone();
                                    let links = links.clone();
                                    Box::pin(async move {
                                        let GarblerOutput {
                                            outputs: output_keys,
                                        } = generate(ctx, store.clone(), delta, call).await?;

                                        let mut store = store.lock().await;
                                        let mut links = links.lock().await;
                                        if links.is_pending(output) {
                                            #[allow(unused_mut)]
                                            let mut link_label = link_output(
                                                &mut links,
                                                &mut store,
                                                output,
                                                &output_keys,
                                            )?;
                                            #[cfg(test)]
                                            if corrupt_link_label {
                                                link_label.corrupt();
                                            }
                                            drop(links);
                                            drop(store);

                                            ctx.io_mut()
                                                .send(link_label)
                                                .await
                                                .map_err(VmError::execute)?;
                                        } else {
                                            drop(links);
                                            store
                                                .set_output(output, &output_keys)
                                                .map_err(VmError::memory)?;
                                        }

                                        Ok(())
                                    })
                                },
                            )
                            .await
                            .map_err(VmError::execute)?;

                        outputs.into_iter().collect::<Result<()>>()?;
                    }

                    Ok::<_, VmError>(())
                })
            },
        )
        .await
        .map_err(VmError::execute)??;

        self.preprocessed.append(&mut preprocessed);

        Ok(())
    }

    fn wants_execute(&self) -> bool {
        let store = self.store.try_lock().unwrap();
        self.preprocessed
            .iter()
            .any(|(inputs, _)| inputs.iter().all(|input| store.is_committed_raw(*input)))
            || self.call_stack.iter().any(|(call, _)| {
                call.inputs()
                    .iter()
                    .all(|slice| store.is_committed_raw(*slice))
            })
    }

    async fn execute(&mut self, ctx: &mut Context) -> Result<()> {
        self.mark_executed()?;

        let delta = *self.store.try_lock().unwrap().delta();

        while !self.call_stack.is_empty() {
            let calls = self.take_execute_calls();

            if calls.is_empty() {
                break;
            }

            let store = self.store.clone();
            let links = self.links.clone();
            let outputs = ctx
                .map(
                    calls,
                    move |ctx: &mut Context, (call, output): (Call, Slice)| {
                        let store = store.clone();
                        let links = links.clone();
                        Box::pin(async move {
                            {
                                let links = links.lock().await;
                                if links.is_pending(output) {
                                    return Err(VmError::execute(std::io::Error::new(
                                        std::io::ErrorKind::InvalidInput,
                                        "linked outputs must be preprocessed",
                                    )));
                                }
                            }

                            let GarblerOutput {
                                outputs: output_keys,
                            } = generate(ctx, store.clone(), delta, call).await?;

                            let mut lock = store.lock().await;
                            lock.set_output(output, &output_keys)
                                .map_err(VmError::memory)?;
                            lock.mark_output_complete(output).map_err(VmError::memory)?;

                            Ok(())
                        })
                    },
                )
                .await
                .map_err(VmError::execute)?;

            outputs.into_iter().collect::<Result<()>>()?;
        }

        self.mark_executed()?;

        Ok(())
    }
}

async fn generate<COT>(
    ctx: &mut Context,
    store: Arc<Mutex<GarblerStore<COT>>>,
    delta: Delta,
    call: Call,
) -> Result<GarblerOutput> {
    let (circ, inputs) = call.into_parts();

    let mut input_keys = Vec::with_capacity(circ.inputs().len());
    {
        let lock = store.lock().await;
        for input in inputs {
            input_keys.extend_from_slice(lock.try_get_keys(input).map_err(VmError::memory)?);
        }
    }

    crate::garbler::generate(ctx, circ, delta, &input_keys)
        .await
        .map_err(VmError::execute)
}

/// Seeds an output that was used as a call input before its producer was
/// submitted.
///
/// Does nothing if `slice` is not a future output.
fn seed_if_future<COT>(
    links: &mut OutputLinks,
    store: &mut GarblerStore<COT>,
    slice: Slice,
) -> Result<()> {
    links.check_slice(slice).map_err(VmError::call)?;

    if !links.is_future(slice) {
        return Ok(());
    }

    let keys = store.sample_keys(slice.len());
    store
        .set_output_keys(slice, &keys)
        .map_err(VmError::memory)?;
    links.mark_pending(slice);

    Ok(())
}

fn link_output<COT>(
    links: &mut OutputLinks,
    store: &mut GarblerStore<COT>,
    slice: Slice,
    keys: &[Key],
) -> Result<OutputLinkLabel> {
    if !store.is_output(slice) {
        return Err(VmError::call(LinkError::NotOutput(slice)));
    } else if !links.is_pending(slice) {
        return Err(VmError::call(LinkError::NotPending(slice)));
    }

    // The target keys were sampled when the output was seeded, so the label
    // maps the produced labels onto them.
    let label = {
        let target = store.try_get_keys(slice).map_err(VmError::memory)?;
        OutputLinkLabel::link(Key::as_blocks(target), Key::as_blocks(keys))
            .map_err(VmError::call)?
    };

    store
        .mark_output_preprocessed(slice)
        .map_err(VmError::memory)?;
    links.mark_ready(slice);

    Ok(label)
}

#[cfg(test)]
mod tests {
    use mpz_circuits::AES128;
    use mpz_common::context::test_st_context;
    use mpz_memory_core::{
        Array, Memory, MemoryExt, ToRaw, ViewExt,
        binary::U8,
        correlated::{Key, Mac},
    };
    use mpz_vm_core::{Call, Callable, CallableExt, Execute};

    use super::{Garbler, link_output, seed_if_future};
    use crate::protocol::semihonest::test_utils::{self, MockEvaluator};

    #[test]
    fn link_duplicate_output() {
        let mut gb: Garbler<_> = test_utils::garbler();

        let key: Array<U8, 16> = gb.alloc().unwrap();
        let msg: Array<U8, 16> = gb.alloc().unwrap();
        gb.mark_private(key).unwrap();
        gb.mark_blind(msg).unwrap();

        // Using the output as a call input before its producer is submitted
        // makes it pending.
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

        let producer = || {
            Call::builder(AES128.clone())
                .arg(key)
                .arg(msg)
                .build()
                .unwrap()
        };

        gb.call_into(producer(), boundary).unwrap();

        let err = gb.call_into(producer(), boundary).unwrap_err();
        assert!(err.to_string().contains("already has a producer"));
    }

    #[tokio::test]
    async fn link_label_is_sent() {
        let mut gb: Garbler<_> = test_utils::garbler();
        let mock = MockEvaluator::new();

        let (mut ctx_gb, mut ctx_mock) = test_st_context(8);

        let key: Array<U8, 16> = gb.alloc().unwrap();
        let msg: Array<U8, 16> = gb.alloc().unwrap();
        gb.mark_private(key).unwrap();
        gb.mark_blind(msg).unwrap();

        // The consumer is preprocessed before the producer is submitted.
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

        let (res, _) = futures::join!(gb.preprocess(&mut ctx_gb), async {
            let circ = AES128.clone();
            ctx_mock
                .try_join(
                    |_ctx| Box::pin(async { Ok::<_, std::io::Error>(()) }),
                    move |ctx| {
                        Box::pin(async move {
                            mock.receive_circuit(ctx, &circ).await.unwrap();
                            Ok::<_, std::io::Error>(())
                        })
                    },
                )
                .await
                .unwrap()
                .unwrap();
        });
        res.unwrap();

        // The producer output is pending, so a link label follows the circuit.
        gb.call_into(
            Call::builder(AES128.clone())
                .arg(key)
                .arg(msg)
                .build()
                .unwrap(),
            boundary,
        )
        .unwrap();

        let (res, label) = futures::join!(gb.preprocess(&mut ctx_gb), async {
            let circ = AES128.clone();
            let (_, label) = ctx_mock
                .try_join(
                    |_ctx| Box::pin(async { Ok::<_, std::io::Error>(()) }),
                    move |ctx| {
                        Box::pin(async move {
                            mock.receive_circuit(ctx, &circ).await.unwrap();
                            Ok::<_, std::io::Error>(mock.receive_link_label(ctx).await)
                        })
                    },
                )
                .await
                .unwrap()
                .unwrap();
            label
        });
        res.unwrap();

        assert_eq!(label.len(), boundary.to_raw().len());
    }

    #[test]
    fn seed_future_output() {
        let mut gb: Garbler<_> = test_utils::garbler();

        let input = gb.alloc_raw(128).unwrap();
        let boundary = gb.alloc_output_raw(128).unwrap();

        let mut store = gb.store.try_lock().unwrap();
        let mut links = gb.links.try_lock().unwrap();

        assert!(links.is_future(boundary));
        assert!(!store.is_set_keys(boundary));

        // Slices which are not future outputs are ignored.
        seed_if_future(&mut links, &mut store, input).unwrap();
        assert!(!links.is_pending(input));

        seed_if_future(&mut links, &mut store, boundary).unwrap();
        assert!(store.is_set_keys(boundary));
        assert!(links.is_pending(boundary));
        assert!(!links.is_future(boundary));

        // Seeding is a no-op once the output is no longer future.
        let keys = store.try_get_keys(boundary).unwrap().to_vec();
        seed_if_future(&mut links, &mut store, boundary).unwrap();
        assert_eq!(store.try_get_keys(boundary).unwrap(), &keys[..]);
    }

    #[test]
    fn link_output_computes_label() {
        let mut gb: Garbler<_> = test_utils::garbler();

        let key = gb.alloc_raw(128).unwrap();
        let boundary = gb.alloc_output_raw(128).unwrap();

        // Using the output before its producer seeds its target keys.
        let _ = gb
            .call_raw(
                Call::builder(AES128.clone())
                    .arg(key)
                    .arg(boundary)
                    .build()
                    .unwrap(),
            )
            .unwrap();

        let target = gb
            .store
            .try_lock()
            .unwrap()
            .try_get_keys(boundary)
            .unwrap()
            .to_vec();
        let produced = gb.store.try_lock().unwrap().sample_keys(boundary.len());

        let label = {
            let mut store = gb.store.try_lock().unwrap();
            let mut links = gb.links.try_lock().unwrap();

            link_output(&mut links, &mut store, boundary, &produced).unwrap()
        };

        // Applying the label to the target keys recovers the produced keys.
        let mut target = Mac::from_blocks(target.iter().map(|key| *key.as_block()).collect());
        label.apply(&mut target);
        assert_eq!(Mac::as_blocks(&target), Key::as_blocks(&produced));

        assert!(!gb.links.try_lock().unwrap().is_pending(boundary));
        assert!(!gb.links.try_lock().unwrap().is_future(boundary));

        // A ready output cannot be linked again.
        let err = {
            let mut store = gb.store.try_lock().unwrap();
            let mut links = gb.links.try_lock().unwrap();

            link_output(&mut links, &mut store, boundary, &produced).unwrap_err()
        };
        assert!(err.to_string().contains("not pending"));

        // Only outputs can be linked.
        let err = {
            let mut store = gb.store.try_lock().unwrap();
            let mut links = gb.links.try_lock().unwrap();

            link_output(&mut links, &mut store, key, &produced).unwrap_err()
        };
        assert!(err.to_string().contains("non-output"));
    }

    #[test]
    fn adopted_output_checks() {
        let mut gb: Garbler<_> = test_utils::garbler();

        let key = gb.alloc_raw(128).unwrap();
        let msg = gb.alloc_raw(128).unwrap();
        let boundary = gb.alloc_output_raw(128).unwrap();

        let producer = || {
            Call::builder(AES128.clone())
                .arg(key)
                .arg(msg)
                .build()
                .unwrap()
        };

        // An output which was not used before its producer is not pending.
        let err = gb.call_into(producer(), boundary).unwrap_err();
        assert!(err.to_string().contains("not pending"));

        // The output must be an allocated output.
        let err = gb.call_into(producer(), key).unwrap_err();
        assert!(err.to_string().contains("not an allocated output"));

        // The output must have the same length as the circuit output.
        let short = gb.alloc_output_raw(8).unwrap();
        let err = gb.call_into(producer(), short).unwrap_err();
        assert!(err.to_string().contains("output length mismatch"));
    }

    #[test]
    fn allocated_output_is_not_decodable() {
        let mut gb: Garbler<_> = test_utils::garbler();
        let output: Array<U8, 16> = gb.alloc_output().unwrap();

        let err = gb.decode(output).unwrap_err();
        assert!(
            err.to_string().contains("cannot be decoded"),
            "unexpected error: {err}"
        );

        // Linking state transitions do not make the output decodable.
        {
            let mut links = gb.links.try_lock().unwrap();
            let raw = output.to_raw();
            links.mark_pending(raw);
            links.mark_ready(raw);
        }

        let err = gb.decode(output).unwrap_err();
        assert!(
            err.to_string().contains("cannot be decoded"),
            "unexpected error: {err}"
        );
    }
}

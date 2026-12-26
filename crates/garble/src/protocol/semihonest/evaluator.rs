use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex;

use mpz_common::{Context, Flush};
use mpz_core::{Block, bitvec::BitVec};
use mpz_garble_core::{EvaluatorOutput, GarbledCircuit, evaluate_garbled_circuits};
use mpz_memory_core::{DecodeFuture, Memory, Slice, View, binary::Binary};
use mpz_ot::cot::COTReceiver;
use mpz_vm_core::{Call, CallError, Callable, Execute, Result, VmError};
use serio::stream::IoStreamExt;

use crate::{
    evaluator::receive_garbled_circuit,
    protocol::semihonest::{
        deps::Dependencies,
        link::{LinkError, OutputLinkLabel, OutputLinks},
        take_preprocess_calls,
    },
    store::EvaluatorStore,
};

/// A call which has been preprocessed, awaiting committed inputs.
#[derive(Debug)]
struct Preprocessed {
    call: Call,
    output: Slice,
    garbled_circuit: GarbledCircuit,
    /// Link label to apply to the evaluated output labels, empty if the output
    /// does not need linking.
    link_label: OutputLinkLabel,
}

/// Semi-honest evaluator.
#[derive(Debug)]
pub struct Evaluator<COT> {
    store: Arc<Mutex<EvaluatorStore<COT>>>,
    links: Arc<Mutex<OutputLinks>>,
    deps: Dependencies,
    call_stack: Vec<(Call, Slice)>,
    preprocessed: Vec<Preprocessed>,
}

impl<COT> Evaluator<COT> {
    /// Creates a new evaluator.
    pub fn new(cot: COT) -> Self {
        Self {
            store: Arc::new(Mutex::new(EvaluatorStore::new(cot))),
            links: Arc::new(Mutex::new(OutputLinks::default())),
            deps: Dependencies::default(),
            call_stack: Vec::new(),
            preprocessed: Vec::new(),
        }
    }

    fn push_call(&mut self, call: Call, output: Slice) -> Result<()> {
        // `output` is validated by the callers: `call_raw` allocates a fresh
        // output, and `call_with_output_raw` checks adopted outputs.
        self.deps
            .record(&call, output)
            .map_err(|()| VmError::call(CallError::CyclicOutput))?;

        let mut links = self.links.try_lock().unwrap();
        // Mark any input which is an output awaiting its producer as pending,
        // so its evaluated labels get linked to those already in use.
        for input in call.inputs() {
            links.check_slice(*input).map_err(VmError::call)?;
            links.mark_pending(*input);
        }
        drop(links);

        self.call_stack.push((call, output));
        Ok(())
    }

    fn take_execute_calls(&mut self) -> Vec<(Call, Slice)> {
        let store = self.store.try_lock().unwrap();
        self.call_stack
            // Extract only a call which has all its inputs committed.
            .extract_if(.., |(call, _)| {
                call.inputs()
                    .iter()
                    .all(|input| store.is_committed_raw(*input))
            })
            .collect()
    }

    fn execute_preprocessed(&mut self) -> Result<()> {
        let mut store = self.store.try_lock().unwrap();
        loop {
            let (calls, outputs): (Vec<_>, Vec<_>) = self
                .preprocessed
                .extract_if(.., |preprocessed| {
                    preprocessed
                        .call
                        .inputs()
                        .iter()
                        .all(|input| store.is_committed_raw(*input))
                })
                .map(|preprocessed| {
                    let Preprocessed {
                        call,
                        output,
                        garbled_circuit,
                        link_label,
                    } = preprocessed;
                    let (circ, inputs) = call.into_parts();
                    let mut input_macs = Vec::with_capacity(circ.inputs().len());
                    for input in inputs {
                        input_macs.extend_from_slice(
                            store
                                .try_get_macs(input)
                                .expect("committed MACs should be set"),
                        );
                    }

                    ((circ, input_macs, garbled_circuit), (output, link_label))
                })
                .unzip();

            if calls.is_empty() {
                break;
            }

            for (
                EvaluatorOutput {
                    outputs: mut output_macs,
                },
                (output, link_label),
            ) in evaluate_garbled_circuits(calls)
                .map_err(VmError::execute)?
                .into_iter()
                .zip(outputs)
            {
                link_label.apply(&mut output_macs);
                store
                    .set_output(output, &output_macs)
                    .map_err(VmError::memory)?;
            }

            store.flush_decode().map_err(VmError::memory)?;
        }

        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn store(&self) -> Arc<Mutex<EvaluatorStore<COT>>> {
        self.store.clone()
    }
}

impl<COT> Memory<Binary> for Evaluator<COT> {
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

impl<COT> View<Binary> for Evaluator<COT>
where
    COT: COTReceiver<bool, Block>,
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

impl<COT> Callable<Binary> for Evaluator<COT> {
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
impl<COT> Execute for Evaluator<COT>
where
    COT: COTReceiver<bool, Block> + Flush + Send + 'static,
    COT::Future: Send + 'static,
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
        // The first call in the call stack is always ready for preprocessing.
        !self.call_stack.is_empty()
    }

    async fn preprocess(&mut self, ctx: &mut Context) -> Result<()> {
        let mut cot = self.store.try_lock().unwrap().acquire_cot();

        let mut call_stack = std::mem::take(&mut self.call_stack);
        let links = self.links.clone();

        let (_, preprocessed) = ctx
            .try_join(
                move |ctx| {
                    Box::pin(async move {
                        // This flush is primarily intended to perform OT setup
                        // concurrently with preprocessing.
                        cot.flush(ctx).await.map_err(VmError::execute)
                    })
                },
                move |ctx| {
                    Box::pin(async move {
                        let mut preprocessed = Vec::new();

                        while !call_stack.is_empty() {
                            let calls = take_preprocess_calls(&mut call_stack);

                            // There must be at least one call ready for
                            // preprocessing
                            // in a non-empty call stack.
                            debug_assert!(!calls.is_empty());

                            let links = links.clone();
                            let mut outputs = ctx
                                .map(calls, move |ctx, (call, output): (Call, Slice)| {
                                    let links = links.clone();
                                    Box::pin(async move {
                                        let garbled_circuit =
                                            receive_garbled_circuit(ctx, call.circ())
                                                .await
                                                .map_err(VmError::execute)?;
                                        let pending = {
                                            let links = links.lock().await;
                                            links.is_pending(output)
                                        };

                                        let link_label = if pending {
                                            let header: OutputLinkLabel = ctx
                                                .io_mut()
                                                .expect_next()
                                                .await
                                                .map_err(VmError::execute)?;

                                            if header.len() != call.circ().outputs().len() {
                                                return Err(VmError::call(
                                                    LinkError::OutputLength {
                                                        expected: call.circ().outputs().len(),
                                                        actual: header.len(),
                                                    },
                                                ));
                                            }

                                            links.lock().await.mark_ready(output);
                                            header
                                        } else {
                                            OutputLinkLabel::default()
                                        };

                                        Ok::<_, VmError>(Preprocessed {
                                            call,
                                            output,
                                            garbled_circuit,
                                            link_label,
                                        })
                                    })
                                })
                                .await
                                .map_err(VmError::execute)?;

                            preprocessed.append(&mut outputs);
                        }

                        Ok::<_, VmError>(preprocessed)
                    })
                },
            )
            .await
            .map_err(VmError::execute)??;

        let mut store = self.store.try_lock().unwrap();
        for preprocessed in preprocessed {
            let preprocessed = preprocessed?;

            store
                .mark_output_preprocessed(preprocessed.output)
                .map_err(VmError::memory)?;
            self.preprocessed.push(preprocessed);
        }

        Ok(())
    }

    fn wants_execute(&self) -> bool {
        let store = self.store.try_lock().unwrap();
        self.preprocessed.iter().any(|preprocessed| {
            preprocessed
                .call
                .inputs()
                .iter()
                .all(|input| store.is_committed_raw(*input))
        }) || self.call_stack.iter().any(|(call, _)| {
            call.inputs()
                .iter()
                .all(|input| store.is_committed_raw(*input))
        })
    }

    async fn execute(&mut self, ctx: &mut Context) -> Result<()> {
        if !self.preprocessed.is_empty() {
            self.execute_preprocessed()?;
        }

        while !self.call_stack.is_empty() {
            let calls = self.take_execute_calls();

            if calls.is_empty() {
                break;
            }

            let store = self.store.clone();
            let links = self.links.clone();
            let outputs = ctx
                .map(calls, move |ctx, (call, output): (Call, Slice)| {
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

                        let EvaluatorOutput { outputs } =
                            evaluate(ctx, store.clone(), call).await?;

                        let mut lock = store.lock().await;
                        lock.set_output(output, &outputs).map_err(VmError::memory)?;

                        Ok(())
                    })
                })
                .await
                .map_err(VmError::execute)?;

            outputs.into_iter().collect::<Result<()>>()?;
        }

        self.store
            .try_lock()
            .unwrap()
            .flush_decode()
            .map_err(VmError::memory)?;

        Ok(())
    }
}

async fn evaluate<COT>(
    ctx: &mut Context,
    store: Arc<Mutex<EvaluatorStore<COT>>>,
    call: Call,
) -> Result<EvaluatorOutput> {
    let (circ, inputs) = call.into_parts();

    let mut input_macs = Vec::with_capacity(circ.inputs().len());
    {
        let lock = store.lock().await;
        for input in inputs {
            input_macs.extend_from_slice(lock.try_get_macs(input).map_err(VmError::memory)?);
        }
    }

    crate::evaluator::evaluate(ctx, circ, &input_macs)
        .await
        .map_err(VmError::execute)
}

#[cfg(test)]
mod tests {
    use mpz_circuits::AES128;
    use mpz_common::context::test_st_context;
    use mpz_memory_core::{Array, MemoryExt, ToRaw, binary::U8};
    use mpz_vm_core::{Call, CallableExt, Execute};

    use super::Evaluator;
    use crate::protocol::semihonest::test_utils::{self, MockGarbler};

    #[test]
    fn link_output_length() {
        let mut ev: Evaluator<_> = test_utils::evaluator();

        let key: Array<U8, 16> = ev.alloc().unwrap();
        let msg: Array<U8, 16> = ev.alloc().unwrap();
        let output: Array<U8, 8> = ev.alloc_output().unwrap();

        let err = ev
            .call_into(
                Call::builder(AES128.clone())
                    .arg(key)
                    .arg(msg)
                    .build()
                    .unwrap(),
                output,
            )
            .unwrap_err();

        assert!(err.to_string().contains("output length mismatch"));
    }

    #[test]
    fn link_not_pending() {
        let mut ev: Evaluator<_> = test_utils::evaluator();

        let key: Array<U8, 16> = ev.alloc().unwrap();
        let msg: Array<U8, 16> = ev.alloc().unwrap();
        let boundary: Array<U8, 16> = ev.alloc_output().unwrap();

        // `boundary` was never used as a call input, so it is not pending.
        let err = ev
            .call_into(
                Call::builder(AES128.clone())
                    .arg(key)
                    .arg(msg)
                    .build()
                    .unwrap(),
                boundary,
            )
            .unwrap_err();

        assert!(err.to_string().contains("not pending"));
    }

    #[test]
    fn link_duplicate_output() {
        let mut ev: Evaluator<_> = test_utils::evaluator();

        let key: Array<U8, 16> = ev.alloc().unwrap();
        let msg: Array<U8, 16> = ev.alloc().unwrap();

        // Using the output as a call input before its producer is submitted
        // makes it pending.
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

        let producer = || {
            Call::builder(AES128.clone())
                .arg(key)
                .arg(msg)
                .build()
                .unwrap()
        };

        ev.call_into(producer(), boundary).unwrap();

        let err = ev.call_into(producer(), boundary).unwrap_err();
        assert!(err.to_string().contains("already has a producer"));
    }

    #[tokio::test]
    async fn link_label_length_mismatch() {
        let mut ev: Evaluator<_> = test_utils::evaluator();
        let mock = MockGarbler::new(test_utils::delta());

        let (mut ctx_ev, mut ctx_mock) = test_st_context(8);

        let key: Array<U8, 16> = ev.alloc().unwrap();
        let msg: Array<U8, 16> = ev.alloc().unwrap();
        let boundary: Array<U8, 16> = ev.alloc_output().unwrap();

        // The consumer is preprocessed before the producer is submitted.
        let _: Array<U8, 16> = ev
            .call(
                Call::builder(AES128.clone())
                    .arg(key)
                    .arg(boundary)
                    .build()
                    .unwrap(),
            )
            .unwrap();

        let (res, ()) = futures::join!(ev.preprocess(&mut ctx_ev), async {
            ctx_mock
                .try_join(
                    |_ctx| Box::pin(async { Ok::<_, std::io::Error>(()) }),
                    move |ctx| {
                        Box::pin(async move {
                            mock.send_circuit(ctx, AES128.clone()).await.unwrap();
                            Ok::<_, std::io::Error>(())
                        })
                    },
                )
                .await
                .unwrap()
                .unwrap();
        });
        res.unwrap();

        // The producer of the boundary is preprocessed later; its link label
        // has the wrong length.
        ev.call_into(
            Call::builder(AES128.clone())
                .arg(key)
                .arg(msg)
                .build()
                .unwrap(),
            boundary,
        )
        .unwrap();

        let (res, ()) = futures::join!(ev.preprocess(&mut ctx_ev), async {
            ctx_mock
                .try_join(
                    |_ctx| Box::pin(async { Ok::<_, std::io::Error>(()) }),
                    move |ctx| {
                        Box::pin(async move {
                            mock.send_circuit(ctx, AES128.clone()).await.unwrap();
                            mock.send_link_label(ctx, 1).await;
                            Ok::<_, std::io::Error>(())
                        })
                    },
                )
                .await
                .unwrap()
                .unwrap();
        });

        let err = res.unwrap_err();
        assert!(err.to_string().contains("output length mismatch"));
    }

    #[tokio::test]
    async fn unsolicited_link_label_desyncs_the_stream() {
        let mut ev: Evaluator<_> = test_utils::evaluator();
        let mock = MockGarbler::new(test_utils::delta());

        let (mut ctx_ev, mut ctx_mock) = test_st_context(8);

        let a: Array<U8, 16> = ev.alloc().unwrap();
        let b: Array<U8, 16> = ev.alloc().unwrap();

        // The outputs are not pending, so no link label is expected. Queue two
        // calls so both share the same preprocessing lane stream.
        let _: Array<U8, 16> = ev
            .call(Call::builder(AES128.clone()).arg(a).arg(b).build().unwrap())
            .unwrap();
        let _: Array<U8, 16> = ev
            .call(Call::builder(AES128.clone()).arg(a).arg(b).build().unwrap())
            .unwrap();

        let (res, ()) = futures::join!(ev.preprocess(&mut ctx_ev), async {
            ctx_mock
                .try_join(
                    |_ctx| Box::pin(async { Ok::<_, std::io::Error>(()) }),
                    move |ctx| {
                        Box::pin(async move {
                            mock.send_circuit(ctx, AES128.clone()).await.unwrap();
                            // Unsolicited: the evaluator does not read a label
                            // for the first call, so it is the next message.
                            mock.send_link_label(ctx, 1).await;
                            Ok::<_, std::io::Error>(())
                        })
                    },
                )
                .await
                .unwrap()
                .unwrap();
        });

        assert!(res.is_err());
    }

    #[test]
    fn allocated_output_is_not_decodable() {
        let mut ev: Evaluator<_> = test_utils::evaluator();
        let output: Array<U8, 16> = ev.alloc_output().unwrap();

        let err = ev.decode(output).unwrap_err();
        assert!(
            err.to_string().contains("cannot be decoded"),
            "unexpected error: {err}"
        );

        // Linking state transitions do not make the output decodable.
        {
            let mut links = ev.links.try_lock().unwrap();
            let raw = output.to_raw();
            links.mark_pending(raw);
            links.mark_ready(raw);
        }

        let err = ev.decode(output).unwrap_err();
        assert!(
            err.to_string().contains("cannot be decoded"),
            "unexpected error: {err}"
        );
    }
}

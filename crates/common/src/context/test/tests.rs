//! Unit tests for recording and replay infrastructure.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

use serio::{SinkExt, stream::IoStreamExt};

use crate::{
    Session, SessionBuilder,
    context::{Context, DEFAULT_CONCURRENCY_LIMIT},
    io::Io,
    mux::{Mux, TestFramedMux, test_framed_mux},
    thread_pool::ThreadPool,
};

use super::{
    recording::{recording_mt_context, recording_st_context},
    replay::replay_mt_context,
    test_st_context,
};

type OpenedIds = Arc<Mutex<Vec<Vec<u8>>>>;
type CountingSessions = (Session, Session, OpenedIds, OpenedIds);

#[derive(Clone)]
struct CountingMux {
    inner: TestFramedMux,
    opened: OpenedIds,
}

impl CountingMux {
    fn new(inner: TestFramedMux) -> (Self, OpenedIds) {
        let opened = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                opened: opened.clone(),
            },
            opened,
        )
    }
}

impl Mux for CountingMux {
    fn open(&self, id: &[u8]) -> Result<Io, std::io::Error> {
        self.opened.lock().unwrap().push(id.to_vec());
        self.inner.open(id)
    }
}

#[derive(Clone)]
struct FailingMux {
    inner: TestFramedMux,
    attempts: OpenedIds,
    fail_id: Arc<Mutex<Option<Vec<u8>>>>,
}

impl FailingMux {
    fn new(inner: TestFramedMux) -> (Self, OpenedIds, Arc<Mutex<Option<Vec<u8>>>>) {
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let fail_id = Arc::new(Mutex::new(None));
        (
            Self {
                inner,
                attempts: attempts.clone(),
                fail_id: fail_id.clone(),
            },
            attempts,
            fail_id,
        )
    }
}

impl Mux for FailingMux {
    fn open(&self, id: &[u8]) -> Result<Io, std::io::Error> {
        self.attempts.lock().unwrap().push(id.to_vec());
        if self.fail_id.lock().unwrap().as_deref() == Some(id) {
            return Err(std::io::Error::other("injected open failure"));
        }
        self.inner.open(id)
    }
}

fn counting_sessions_with(pool: Option<ThreadPool>, concurrency_limit: usize) -> CountingSessions {
    let (mux_a, mux_b) = test_framed_mux(1024 * 1024);
    let (mux_a, opened_a) = CountingMux::new(mux_a);
    let (mux_b, opened_b) = CountingMux::new(mux_b);

    let build = |mux: CountingMux| {
        let mut builder = SessionBuilder::default().concurrency_limit(concurrency_limit);
        builder = match &pool {
            Some(pool) => builder.pool(pool.clone()),
            None => builder.cooperative(),
        };
        builder.build(mux).unwrap()
    };

    (build(mux_a), build(mux_b), opened_a, opened_b)
}

fn counting_sessions() -> CountingSessions {
    counting_sessions_with(None, DEFAULT_CONCURRENCY_LIMIT)
}

async fn map_send_recv(sender: &mut Context, receiver: &mut Context, items: Vec<u32>) -> Vec<u32> {
    let receiver_items = items.clone();
    let send = sender.map(items, |ctx: &mut Context, item: u32| {
        Box::pin(async move {
            ctx.io_mut().send(item).await.unwrap();
        })
    });
    let recv = receiver.map(receiver_items, |ctx: &mut Context, _item: u32| {
        Box::pin(async move {
            let msg: u32 = ctx.io_mut().expect_next().await.unwrap();
            msg
        })
    });
    let (send_res, recv_res) = futures::join!(send, recv);
    send_res.unwrap();
    recv_res.unwrap()
}

async fn map_identity(ctx: &mut Context, items: Vec<u32>) -> Result<Vec<u32>, crate::ContextError> {
    ctx.map(items, |_ctx: &mut Context, x: u32| {
        Box::pin(async move { x })
    })
    .await
}

async fn map_receive(ctx: &mut Context, count: usize) -> Vec<u32> {
    ctx.map(vec![0u32; count], |ctx: &mut Context, _item: u32| {
        Box::pin(async move {
            let msg: u32 = ctx.io_mut().expect_next().await.unwrap();
            msg
        })
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn test_recording_st_context() {
    let (mut ctx_0, mut ctx_1, recorded) = recording_st_context(1024 * 1024);

    // Send a message from ctx_1 to ctx_0 (this should be recorded)
    ctx_1.io_mut().send(42u32).await.unwrap();
    ctx_1.io_mut().send(vec![1u8, 2, 3, 4]).await.unwrap();

    // Receive on ctx_0
    let msg1: u32 = ctx_0.io_mut().expect_next().await.unwrap();
    let msg2: Vec<u8> = ctx_0.io_mut().expect_next().await.unwrap();

    assert_eq!(msg1, 42);
    assert_eq!(msg2, vec![1, 2, 3, 4]);

    // Verify something was recorded
    let recorded_data = recorded.lock().unwrap();
    assert!(
        !recorded_data.channels.is_empty(),
        "should have recorded channels"
    );
    let total_bytes: usize = recorded_data.channels.values().map(Vec::len).sum();
    assert!(total_bytes > 0, "should have recorded bytes");
}

#[tokio::test]
async fn test_st_try_join_concurrent() {
    let (mut ctx_0, mut ctx_1) = test_st_context(32);

    // Each branch sends before receiving. If the branches were sequential on
    // one stream, both peers would block in their first branch forever.
    let (result_0, result_1) = futures::join!(
        ctx_0.try_join(
            |ctx| {
                Box::pin(async move {
                    ctx.io_mut().send(1u8).await?;
                    let value: u8 = ctx.io_mut().expect_next().await?;
                    Ok::<_, std::io::Error>(value)
                })
            },
            |ctx| {
                Box::pin(async move {
                    let value: u8 = ctx.io_mut().expect_next().await?;
                    ctx.io_mut().send(2u8).await?;
                    Ok::<_, std::io::Error>(value)
                })
            },
        ),
        ctx_1.try_join(
            |ctx| {
                Box::pin(async move {
                    let value: u8 = ctx.io_mut().expect_next().await?;
                    ctx.io_mut().send(2u8).await?;
                    Ok::<_, std::io::Error>(value)
                })
            },
            |ctx| {
                Box::pin(async move {
                    ctx.io_mut().send(1u8).await?;
                    let value: u8 = ctx.io_mut().expect_next().await?;
                    Ok::<_, std::io::Error>(value)
                })
            },
        )
    );

    assert_eq!(result_0.unwrap().unwrap(), (2, 1));
    assert_eq!(result_1.unwrap().unwrap(), (1, 2));
}

#[tokio::test]
async fn test_recording_determinism() {
    // Run the same protocol twice and verify recorded bytes are identical
    async fn run_protocol(ctx_0: &mut Context, ctx_1: &mut Context) {
        ctx_1.io_mut().send(123u64).await.unwrap();
        ctx_1.io_mut().send("hello".to_string()).await.unwrap();
        ctx_1.io_mut().send(vec![10u8; 100]).await.unwrap();

        let _: u64 = ctx_0.io_mut().expect_next().await.unwrap();
        let _: String = ctx_0.io_mut().expect_next().await.unwrap();
        let _: Vec<u8> = ctx_0.io_mut().expect_next().await.unwrap();
    }

    // First run
    let (mut ctx_0a, mut ctx_1a, recorded_a) = recording_st_context(1024 * 1024);
    run_protocol(&mut ctx_0a, &mut ctx_1a).await;

    // Second run
    let (mut ctx_0b, mut ctx_1b, recorded_b) = recording_st_context(1024 * 1024);
    run_protocol(&mut ctx_0b, &mut ctx_1b).await;

    // Verify recordings are identical
    let bytes_a = recorded_a.lock().unwrap();
    let bytes_b = recorded_b.lock().unwrap();
    assert_eq!(
        bytes_a.channels, bytes_b.channels,
        "recordings should be deterministic"
    );
}

#[tokio::test]
async fn test_recording_mt_context() {
    let (exec_0, exec_1, recorded) = recording_mt_context(1024 * 1024);

    let mut ctx_0 = exec_0.new_context().unwrap();
    let mut ctx_1 = exec_1.new_context().unwrap();

    // Send a message from ctx_1 to ctx_0 (this should be recorded)
    ctx_1.io_mut().send(42u32).await.unwrap();
    ctx_1.io_mut().send(vec![1u8, 2, 3, 4]).await.unwrap();

    // Receive on ctx_0
    let msg1: u32 = ctx_0.io_mut().expect_next().await.unwrap();
    let msg2: Vec<u8> = ctx_0.io_mut().expect_next().await.unwrap();

    assert_eq!(msg1, 42);
    assert_eq!(msg2, vec![1, 2, 3, 4]);

    // Verify something was recorded
    let recorded_data = recorded.lock().unwrap();
    assert!(
        !recorded_data.channels.is_empty(),
        "should have recorded channels"
    );

    // Check that the recorded channel has data
    let total_bytes: usize = recorded_data.channels.values().map(|v| v.len()).sum();
    assert!(total_bytes > 0, "should have recorded bytes");
}

#[tokio::test]
async fn test_replay_mt_context() {
    // First: record some messages
    let (exec_0, exec_1, recorded) = recording_mt_context(1024 * 1024);

    let mut ctx_0 = exec_0.new_context().unwrap();
    let mut ctx_1 = exec_1.new_context().unwrap();

    // Send messages from ctx_1 (verifier) to ctx_0 (prover)
    ctx_1.io_mut().send(42u32).await.unwrap();
    ctx_1.io_mut().send("hello".to_string()).await.unwrap();

    // Receive on ctx_0
    let _: u32 = ctx_0.io_mut().expect_next().await.unwrap();
    let _: String = ctx_0.io_mut().expect_next().await.unwrap();

    // Get recorded data
    let recorded_data = recorded.lock().unwrap().clone();

    // Now replay to a new context
    let replay_exec = replay_mt_context(recorded_data);
    let mut replay_ctx = replay_exec.new_context().unwrap();

    // Should be able to receive the same messages from replay
    let msg1: u32 = replay_ctx.io_mut().expect_next().await.unwrap();
    let msg2: String = replay_ctx.io_mut().expect_next().await.unwrap();

    assert_eq!(msg1, 42);
    assert_eq!(msg2, "hello");
}

#[tokio::test]
async fn test_recording_mt_multiple_channels() {
    // Test that recording works correctly with multiple channels via
    // ctx.try_join()
    let (exec_0, exec_1, recorded) = recording_mt_context(1024 * 1024);

    let mut ctx_0 = exec_0.new_context().unwrap();
    let mut ctx_1 = exec_1.new_context().unwrap();

    // Run both sides concurrently
    let (result, send_result) = futures::join!(
        // ctx_0 uses try_join to receive on multiple channels
        ctx_0.try_join(
            |ctx: &mut Context| Box::pin(async move {
                let msg: u32 = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
            |ctx: &mut Context| Box::pin(async move {
                let msg: u64 = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
        ),
        // ctx_1 uses try_join to send on multiple channels
        ctx_1.try_join(
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send(42u32).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send(123u64).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
        )
    );

    let (msg_a, msg_b) = result.unwrap().unwrap();
    send_result.unwrap().unwrap();

    assert_eq!(msg_a, 42);
    assert_eq!(msg_b, 123);

    // Verify multiple channels were recorded
    let recorded_data = recorded.lock().unwrap();
    println!(
        "Recorded {} channels: {:?}",
        recorded_data.channels.len(),
        recorded_data.channels.keys().collect::<Vec<_>>()
    );

    // Should have more than 1 channel (main + at least one child)
    assert!(
        recorded_data.channels.len() > 1,
        "expected multiple channels, got {}",
        recorded_data.channels.len()
    );

    // Each channel should have some data
    for (id, bytes) in &recorded_data.channels {
        println!("Channel {:?}: {} bytes", id, bytes.len());
        assert!(!bytes.is_empty(), "channel {:?} should have data", id);
    }
}

#[tokio::test]
async fn test_recording_mt_try_join3() {
    let (exec_0, exec_1, recorded) = recording_mt_context(1024 * 1024);

    let mut ctx_0 = exec_0.new_context().unwrap();
    let mut ctx_1 = exec_1.new_context().unwrap();

    let (result, send_result) = futures::join!(
        ctx_0.try_join3(
            |ctx: &mut Context| Box::pin(async move {
                let msg: u32 = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
            |ctx: &mut Context| Box::pin(async move {
                let msg: u64 = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
            |ctx: &mut Context| Box::pin(async move {
                let msg: String = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
        ),
        ctx_1.try_join3(
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send(42u32).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send(123u64).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send("hello".to_string()).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
        )
    );

    let (msg_a, msg_b, msg_c) = result.unwrap().unwrap();
    send_result.unwrap().unwrap();

    assert_eq!(msg_a, 42);
    assert_eq!(msg_b, 123);
    assert_eq!(msg_c, "hello");

    let recorded_data = recorded.lock().unwrap();
    println!(
        "try_join3: Recorded {} channels: {:?}",
        recorded_data.channels.len(),
        recorded_data.channels.keys().collect::<Vec<_>>()
    );

    // Should have 3 channels (one per fork)
    assert!(
        recorded_data.channels.len() >= 3,
        "expected at least 3 channels, got {}",
        recorded_data.channels.len()
    );
}

#[tokio::test]
async fn test_recording_mt_try_join4() {
    let (exec_0, exec_1, recorded) = recording_mt_context(1024 * 1024);

    let mut ctx_0 = exec_0.new_context().unwrap();
    let mut ctx_1 = exec_1.new_context().unwrap();

    let (result, send_result) = futures::join!(
        ctx_0.try_join4(
            |ctx: &mut Context| Box::pin(async move {
                let msg: u32 = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
            |ctx: &mut Context| Box::pin(async move {
                let msg: u64 = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
            |ctx: &mut Context| Box::pin(async move {
                let msg: String = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
            |ctx: &mut Context| Box::pin(async move {
                let msg: Vec<u8> = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
        ),
        ctx_1.try_join4(
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send(42u32).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send(123u64).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send("hello".to_string()).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send(vec![1u8, 2, 3]).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
        )
    );

    let (msg_a, msg_b, msg_c, msg_d) = result.unwrap().unwrap();
    send_result.unwrap().unwrap();

    assert_eq!(msg_a, 42);
    assert_eq!(msg_b, 123);
    assert_eq!(msg_c, "hello");
    assert_eq!(msg_d, vec![1u8, 2, 3]);

    let recorded_data = recorded.lock().unwrap();
    println!(
        "try_join4: Recorded {} channels: {:?}",
        recorded_data.channels.len(),
        recorded_data.channels.keys().collect::<Vec<_>>()
    );

    assert!(
        recorded_data.channels.len() >= 4,
        "expected at least 4 channels, got {}",
        recorded_data.channels.len()
    );
}

#[tokio::test]
async fn test_recording_mt_map() {
    let (exec_0, exec_1, recorded) = recording_mt_context(1024 * 1024);

    let mut ctx_0 = exec_0.new_context().unwrap();
    let mut ctx_1 = exec_1.new_context().unwrap();

    // Create items to map over
    let items: Vec<u32> = (0..8).collect();

    let (recv_results, send_results) = futures::join!(
        ctx_0.map(items.clone(), |ctx: &mut Context, _item: u32| Box::pin(
            async move {
                let msg: u32 = ctx.io_mut().expect_next().await.unwrap();
                msg
            }
        ),),
        ctx_1.map(items, |ctx: &mut Context, item: u32| Box::pin(async move {
            ctx.io_mut().send(item * 10).await.unwrap();
        }),)
    );

    let recv_results = recv_results.unwrap();
    send_results.unwrap();

    // Results should be [0, 10, 20, 30, 40, 50, 60, 70] (order may vary)
    let mut sorted_results = recv_results.clone();
    sorted_results.sort();
    assert_eq!(sorted_results, vec![0, 10, 20, 30, 40, 50, 60, 70]);

    let recorded_data = recorded.lock().unwrap();
    println!(
        "map: Recorded {} channels: {:?}",
        recorded_data.channels.len(),
        recorded_data.channels.keys().collect::<Vec<_>>()
    );

    // Should have multiple channels (distributed across workers)
    assert!(
        recorded_data.channels.len() > 1,
        "expected multiple channels from map, got {}",
        recorded_data.channels.len()
    );
}

#[tokio::test]
async fn test_recording_mt_nested_try_join() {
    let (exec_0, exec_1, recorded) = recording_mt_context(1024 * 1024);

    let mut ctx_0 = exec_0.new_context().unwrap();
    let mut ctx_1 = exec_1.new_context().unwrap();

    let (result, send_result) = futures::join!(
        // Outer try_join
        ctx_0.try_join(
            // Inner try_join in first branch
            |ctx: &mut Context| Box::pin(async move {
                // Receive the outer child's message first
                let outer_msg: u32 = ctx.io_mut().expect_next().await.unwrap();
                assert_eq!(outer_msg, 999);
                let inner_result = ctx
                    .try_join(
                        |ctx: &mut Context| {
                            Box::pin(async move {
                                let msg: u32 = ctx.io_mut().expect_next().await.unwrap();
                                Ok::<_, std::io::Error>(msg)
                            })
                        },
                        |ctx: &mut Context| {
                            Box::pin(async move {
                                let msg: u64 = ctx.io_mut().expect_next().await.unwrap();
                                Ok::<_, std::io::Error>(msg)
                            })
                        },
                    )
                    .await
                    .unwrap()
                    .unwrap();
                Ok::<_, std::io::Error>(inner_result)
            }),
            // Simple receive in second branch
            |ctx: &mut Context| Box::pin(async move {
                let msg: String = ctx.io_mut().expect_next().await.unwrap();
                Ok::<_, std::io::Error>(msg)
            }),
        ),
        // Matching structure on sender side
        ctx_1.try_join(
            |ctx: &mut Context| Box::pin(async move {
                // Write something on outer child before inner try_join
                ctx.io_mut().send(999u32).await.unwrap();
                ctx.try_join(
                    |ctx: &mut Context| {
                        Box::pin(async move {
                            ctx.io_mut().send(42u32).await.unwrap();
                            Ok::<_, std::io::Error>(())
                        })
                    },
                    |ctx: &mut Context| {
                        Box::pin(async move {
                            ctx.io_mut().send(123u64).await.unwrap();
                            Ok::<_, std::io::Error>(())
                        })
                    },
                )
                .await
                .unwrap()
                .unwrap();
                Ok::<_, std::io::Error>(())
            }),
            |ctx: &mut Context| Box::pin(async move {
                ctx.io_mut().send("nested".to_string()).await.unwrap();
                Ok::<_, std::io::Error>(())
            }),
        )
    );

    let ((msg_a, msg_b), msg_c) = result.unwrap().unwrap();
    send_result.unwrap().unwrap();

    assert_eq!(msg_a, 42);
    assert_eq!(msg_b, 123);
    assert_eq!(msg_c, "nested");

    let recorded_data = recorded.lock().unwrap();
    println!(
        "nested: Recorded {} channels: {:?}",
        recorded_data.channels.len(),
        recorded_data.channels.keys().collect::<Vec<_>>()
    );

    // Should have at least 4 channels (outer 2 + inner 2)
    assert!(
        recorded_data.channels.len() >= 4,
        "expected at least 4 channels from nested try_join, got {}",
        recorded_data.channels.len()
    );
}

#[tokio::test]
async fn test_map_respects_concurrency_limit() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    const LIMIT: usize = 3;

    let (mux, _peer) = crate::mux::test_framed_mux(1024);
    let session = crate::session::SessionBuilder::default()
        .cooperative()
        .concurrency_limit(LIMIT)
        .build(mux)
        .unwrap();
    let mut ctx = session.new_context().unwrap();

    // Tracks how many item futures are running at once and the peak observed.
    let active = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));

    let items: Vec<u32> = (0..12).collect();
    let results = ctx
        .map(items, {
            let active = active.clone();
            let max_seen = max_seen.clone();
            move |_ctx: &mut Context, item: u32| {
                let active = active.clone();
                let max_seen = max_seen.clone();
                Box::pin(async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_seen.fetch_max(now, Ordering::SeqCst);
                    // Yield repeatedly so concurrently-buffered futures overlap
                    // before any of them completes.
                    for _ in 0..8 {
                        tokio::task::yield_now().await;
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                    item
                })
            }
        })
        .await
        .unwrap();

    // Results are returned in input order regardless of the bound.
    assert_eq!(results, (0..12).collect::<Vec<_>>());
    // Concurrency never exceeded the limit, and reached it (more items than the
    // limit, so the window is fully utilized).
    assert_eq!(max_seen.load(Ordering::SeqCst), LIMIT);
}

/// Two parties mapping far more items than the concurrency limit must stay in
/// lockstep: both sides derive the same lanes, and results come back in input
/// order regardless of which lane handled which item.
#[tokio::test]
async fn test_recording_mt_map_beyond_concurrency_limit() {
    let (session_0, session_1, recorded) = recording_mt_context(1024 * 1024);

    let mut ctx_0 = session_0.new_context().unwrap();
    let mut ctx_1 = session_1.new_context().unwrap();

    // Far more items than the concurrency limit.
    let items: Vec<u32> = (0..(DEFAULT_CONCURRENCY_LIMIT as u32 * 3 + 1)).collect();

    let (recv_results, send_results) = futures::join!(
        ctx_0.map(items.clone(), |ctx: &mut Context, _item: u32| Box::pin(
            async move {
                let msg: u32 = ctx.io_mut().expect_next().await.unwrap();
                msg
            }
        )),
        ctx_1.map(items.clone(), |ctx: &mut Context, item: u32| Box::pin(
            async move {
                ctx.io_mut().send(item * 10).await.unwrap();
            }
        ))
    );

    let recv_results = recv_results.unwrap();
    send_results.unwrap();

    assert_eq!(
        recv_results,
        items.iter().map(|item| item * 10).collect::<Vec<_>>()
    );

    // Channel usage is bounded by the lane count rather than growing with the
    // number of items, which would exhaust the multiplexer's channel budget.
    let recorded_data = recorded.lock().unwrap();
    assert_eq!(
        recorded_data.channels.len(),
        DEFAULT_CONCURRENCY_LIMIT,
        "map must not open more than one channel per lane"
    );
}

#[tokio::test]
async fn test_map_reuses_lanes_across_sequential_calls() {
    let (session_a, session_b, opened_a, opened_b) = counting_sessions();
    let mut ctx_a = session_a.new_context().unwrap();
    let mut ctx_b = session_b.new_context().unwrap();

    // Only the top-level context channel has been opened so far.
    assert_eq!(opened_a.lock().unwrap().len(), 1);
    assert_eq!(opened_b.lock().unwrap().len(), 1);

    // Open lanes progressively: 2, then 5, then 9.
    let items: Vec<u32> = (0..2).collect();
    let received = map_send_recv(&mut ctx_a, &mut ctx_b, items.clone()).await;
    assert_eq!(received, items);
    assert_eq!(opened_a.lock().unwrap().len(), 3);
    assert_eq!(opened_b.lock().unwrap().len(), 3);

    let items: Vec<u32> = (10..15).collect();
    let received = map_send_recv(&mut ctx_a, &mut ctx_b, items.clone()).await;
    assert_eq!(received, items);
    assert_eq!(opened_a.lock().unwrap().len(), 6);
    assert_eq!(opened_b.lock().unwrap().len(), 6);
    assert_eq!(*opened_a.lock().unwrap(), *opened_b.lock().unwrap());
    let five_lane_ids_a = opened_a.lock().unwrap().clone();

    let items: Vec<u32> = (20..29).collect();
    let received = map_send_recv(&mut ctx_a, &mut ctx_b, items.clone()).await;
    assert_eq!(received, items);
    assert_eq!(opened_a.lock().unwrap().len(), 10);
    assert_eq!(opened_b.lock().unwrap().len(), 10);
    assert_eq!(opened_a.lock().unwrap()[..6], five_lane_ids_a[..]);
    assert_eq!(*opened_a.lock().unwrap(), *opened_b.lock().unwrap());

    // Same width reuses every lane without opening any channel.
    let items: Vec<u32> = (30..39).collect();
    let received = map_send_recv(&mut ctx_a, &mut ctx_b, items.clone()).await;
    assert_eq!(received, items);
    assert_eq!(opened_a.lock().unwrap().len(), 10);
    assert_eq!(opened_b.lock().unwrap().len(), 10);

    // Narrower call reuses a subset without opening any channel.
    let items = vec![100, 101, 102];
    let received = map_send_recv(&mut ctx_a, &mut ctx_b, items.clone()).await;
    assert_eq!(received, items);
    assert_eq!(opened_a.lock().unwrap().len(), 10);
    assert_eq!(opened_b.lock().unwrap().len(), 10);
}

#[tokio::test]
async fn test_map_reuses_lanes_with_thread_pool_and_limit() {
    let pool = ThreadPool::builder().num_threads(2).build().unwrap();
    let (session_a, session_b, opened_a, opened_b) = counting_sessions_with(Some(pool), 4);
    let mut ctx_a = session_a.new_context().unwrap();
    let mut ctx_b = session_b.new_context().unwrap();

    // Progressively grow up to the limit, then use wider and narrower batches.
    // Widths: 1, 2, 3, 5, 10 (capped at 4), 3.
    for (round, (width, expected_opens)) in
        [(1usize, 2usize), (2, 3), (3, 4), (5, 5), (10, 5), (3, 5)]
            .into_iter()
            .enumerate()
    {
        let round = round as u32;
        let items: Vec<u32> = (0..width as u32).map(|i| round * 100 + i).collect();
        let received = map_send_recv(&mut ctx_a, &mut ctx_b, items.clone()).await;
        assert_eq!(received, items);
        assert_eq!(opened_a.lock().unwrap().len(), expected_opens);
        assert_eq!(opened_b.lock().unwrap().len(), expected_opens);
    }
}

#[tokio::test]
async fn test_empty_map_opens_no_lanes() {
    let (session_a, _session_b, opened_a, _opened_b) = counting_sessions();
    let mut ctx_a = session_a.new_context().unwrap();
    let ctx_id = ctx_a.id().clone();

    let result: Vec<u32> = ctx_a
        .map(Vec::new(), |_ctx: &mut Context, x: u32| {
            Box::pin(async move { x })
        })
        .await
        .unwrap();
    assert!(result.is_empty());
    assert_eq!(opened_a.lock().unwrap().len(), 1);

    // The empty map still consumes fork index 0, so join uses fork index 1.
    // Non-map forks open only their own child channels, not map lanes.
    let (left, right) = ctx_a
        .join(
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
        )
        .await
        .unwrap();
    assert_eq!(left, ctx_id.child(1).child(0));
    assert_eq!(right, ctx_id.child(1).child(1));
    assert_eq!(opened_a.lock().unwrap().len(), 3);

    // Empty map after a join still opens nothing, but consumes fork index 2.
    let result: Vec<u32> = ctx_a
        .map(Vec::new(), |_ctx: &mut Context, x: u32| {
            Box::pin(async move { x })
        })
        .await
        .unwrap();
    assert!(result.is_empty());
    assert_eq!(opened_a.lock().unwrap().len(), 3);

    // The first non-empty map consumes fork index 3 for its lane namespace.
    let result = ctx_a
        .map(vec![1u32, 2], |_ctx: &mut Context, x: u32| {
            Box::pin(async move { x })
        })
        .await
        .unwrap();
    assert_eq!(result, vec![1, 2]);
    let ids = opened_a.lock().unwrap();
    assert_eq!(ids.len(), 5);
    assert_eq!(ids[3], ctx_id.child(3).child(0).as_bytes());
    assert_eq!(ids[4], ctx_id.child(3).child(1).as_bytes());
}

#[tokio::test]
async fn test_nested_maps_reuse_lanes() {
    let (session_a, session_b, opened_a, opened_b) = counting_sessions();
    let mut ctx_a = session_a.new_context().unwrap();
    let mut ctx_b = session_b.new_context().unwrap();

    async fn nested_map(ctx: &mut Context, items: Vec<u32>) -> Vec<Vec<u32>> {
        ctx.map(items, |ctx: &mut Context, item: u32| {
            Box::pin(async move {
                ctx.map(vec![item, item + 100], |_ctx: &mut Context, x: u32| {
                    Box::pin(async move { x * 2 })
                })
                .await
                .unwrap()
            })
        })
        .await
        .unwrap()
    }

    let items = vec![1u32, 2];
    let (result_a, result_b) = futures::join!(
        nested_map(&mut ctx_a, items.clone()),
        nested_map(&mut ctx_b, items.clone()),
    );
    let expected = vec![vec![2, 202], vec![4, 204]];
    assert_eq!(result_a, expected);
    assert_eq!(result_b, expected);

    // Root context + 2 outer lanes + 2 nested lanes under each outer lane.
    assert_eq!(opened_a.lock().unwrap().len(), 7);
    assert_eq!(opened_b.lock().unwrap().len(), 7);
    assert_eq!(*opened_a.lock().unwrap(), *opened_b.lock().unwrap());

    // A second nested map reuses both outer and nested lanes.
    let (result_a, result_b) = futures::join!(
        nested_map(&mut ctx_a, vec![3, 4]),
        nested_map(&mut ctx_b, vec![3, 4]),
    );
    let expected = vec![vec![6, 206], vec![8, 208]];
    assert_eq!(result_a, expected);
    assert_eq!(result_b, expected);
    assert_eq!(opened_a.lock().unwrap().len(), 7);
    assert_eq!(opened_b.lock().unwrap().len(), 7);

    let ids = opened_a.lock().unwrap();
    let unique: HashSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len());
}

#[tokio::test]
async fn test_sibling_maps_and_join_ids_do_not_collide() {
    let (session_a, session_b, opened_a, opened_b) = counting_sessions();
    let mut ctx_a = session_a.new_context().unwrap();
    let mut ctx_b = session_b.new_context().unwrap();

    let (joined_a, joined_b) = futures::join!(
        ctx_a.join(
            |ctx: &mut Context| Box::pin(async move {
                ctx.map(vec![1u32, 2], |_ctx: &mut Context, x: u32| {
                    Box::pin(async move { x })
                })
                .await
            }),
            |ctx: &mut Context| Box::pin(async move {
                ctx.map(vec![3u32, 4], |_ctx: &mut Context, x: u32| {
                    Box::pin(async move { x })
                })
                .await
            }),
        ),
        ctx_b.join(
            |ctx: &mut Context| Box::pin(async move {
                ctx.map(vec![1u32, 2], |_ctx: &mut Context, x: u32| {
                    Box::pin(async move { x })
                })
                .await
            }),
            |ctx: &mut Context| Box::pin(async move {
                ctx.map(vec![3u32, 4], |_ctx: &mut Context, x: u32| {
                    Box::pin(async move { x })
                })
                .await
            }),
        ),
    );

    let (left_a, right_a) = joined_a.unwrap();
    assert_eq!(left_a.unwrap(), vec![1, 2]);
    assert_eq!(right_a.unwrap(), vec![3, 4]);
    let (left_b, right_b) = joined_b.unwrap();
    assert_eq!(left_b.unwrap(), vec![1, 2]);
    assert_eq!(right_b.unwrap(), vec![3, 4]);

    // Root context + 2 join children + 2 lanes in each sibling branch.
    assert_eq!(opened_a.lock().unwrap().len(), 7);
    assert_eq!(opened_b.lock().unwrap().len(), 7);

    // A map on the parent after a join uses a distinct lane namespace.
    let parent_map = ctx_a.map(vec![5u32, 6], |_ctx: &mut Context, x: u32| {
        Box::pin(async move { x })
    });
    let parent_map_peer = ctx_b.map(vec![5u32, 6], |_ctx: &mut Context, x: u32| {
        Box::pin(async move { x })
    });
    let (result_a, result_b) = futures::join!(parent_map, parent_map_peer);
    assert_eq!(result_a.unwrap(), vec![5, 6]);
    assert_eq!(result_b.unwrap(), vec![5, 6]);
    assert_eq!(opened_a.lock().unwrap().len(), 9);
    assert_eq!(opened_b.lock().unwrap().len(), 9);

    let ids = opened_a.lock().unwrap();
    let unique: HashSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len());
}

#[tokio::test]
async fn test_map_fork_layout_matches_peer_across_mixed_calls() {
    let (session_a, session_b, opened_a, opened_b) = counting_sessions();
    let mut ctx_a = session_a.new_context().unwrap();
    let mut ctx_b = session_b.new_context().unwrap();
    let ctx_id = ctx_a.id().clone();
    assert_eq!(&ctx_id, ctx_b.id());

    // Empty map consumes fork index 0 but opens no lanes.
    let (result_a, result_b) = futures::join!(
        map_identity(&mut ctx_a, Vec::new()),
        map_identity(&mut ctx_b, Vec::new()),
    );
    assert!(result_a.unwrap().is_empty());
    assert!(result_b.unwrap().is_empty());
    assert_eq!(opened_a.lock().unwrap().len(), 1);
    assert_eq!(opened_b.lock().unwrap().len(), 1);

    // First non-empty map consumes fork index 1 and reserves it for lanes.
    let (result_a, result_b) = futures::join!(
        map_identity(&mut ctx_a, vec![1, 2]),
        map_identity(&mut ctx_b, vec![1, 2]),
    );
    assert_eq!(result_a.unwrap(), vec![1, 2]);
    assert_eq!(result_b.unwrap(), vec![1, 2]);

    // Second map consumes fork index 2 but reuses lanes under fork index 1,
    // opening only the newly needed lane.
    let (result_a, result_b) = futures::join!(
        map_identity(&mut ctx_a, vec![3, 4, 5]),
        map_identity(&mut ctx_b, vec![3, 4, 5]),
    );
    assert_eq!(result_a.unwrap(), vec![3, 4, 5]);
    assert_eq!(result_b.unwrap(), vec![3, 4, 5]);

    // Join consumes fork index 3.
    let (joined_a, joined_b) = futures::join!(
        ctx_a.join(
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
        ),
        ctx_b.join(
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
        ),
    );
    let (left_a, right_a) = joined_a.unwrap();
    assert_eq!(left_a, ctx_id.child(3).child(0));
    assert_eq!(right_a, ctx_id.child(3).child(1));
    let (left_b, right_b) = joined_b.unwrap();
    assert_eq!(left_b, left_a);
    assert_eq!(right_b, right_a);

    // Map consumes fork index 4 and reuses the lane namespace from fork 1.
    let (result_a, result_b) = futures::join!(
        map_identity(&mut ctx_a, vec![6, 7]),
        map_identity(&mut ctx_b, vec![6, 7]),
    );
    assert_eq!(result_a.unwrap(), vec![6, 7]);
    assert_eq!(result_b.unwrap(), vec![6, 7]);

    // Empty map consumes fork index 5.
    let (result_a, result_b) = futures::join!(
        map_identity(&mut ctx_a, Vec::new()),
        map_identity(&mut ctx_b, Vec::new()),
    );
    assert!(result_a.unwrap().is_empty());
    assert!(result_b.unwrap().is_empty());

    // Join consumes fork index 6.
    let (joined_a, _) = futures::join!(
        ctx_a.join(
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
        ),
        ctx_b.join(
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
            |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
        ),
    );
    let (left_a, right_a) = joined_a.unwrap();
    assert_eq!(left_a, ctx_id.child(6).child(0));
    assert_eq!(right_a, ctx_id.child(6).child(1));

    assert_eq!(*opened_a.lock().unwrap(), *opened_b.lock().unwrap());
    let ids = opened_a.lock().unwrap();
    let expected = vec![
        ctx_id.as_bytes().to_vec(),
        ctx_id.child(1).child(0).as_bytes().to_vec(),
        ctx_id.child(1).child(1).as_bytes().to_vec(),
        ctx_id.child(1).child(2).as_bytes().to_vec(),
        ctx_id.child(3).child(0).as_bytes().to_vec(),
        ctx_id.child(3).child(1).as_bytes().to_vec(),
        ctx_id.child(6).child(0).as_bytes().to_vec(),
        ctx_id.child(6).child(1).as_bytes().to_vec(),
    ];
    assert_eq!(*ids, expected);
}

#[tokio::test]
async fn test_separate_session_contexts_have_independent_reusable_pools() {
    let (session_a, session_b, opened_a, opened_b) = counting_sessions();
    let mut ctx_a0 = session_a.new_context().unwrap();
    let mut ctx_a1 = session_a.new_context().unwrap();
    let mut ctx_b0 = session_b.new_context().unwrap();
    let mut ctx_b1 = session_b.new_context().unwrap();

    assert_eq!(opened_a.lock().unwrap().len(), 2);
    assert_eq!(opened_b.lock().unwrap().len(), 2);

    let (result_0, result_1) = futures::join!(
        map_send_recv(&mut ctx_a0, &mut ctx_b0, vec![1, 2]),
        map_send_recv(&mut ctx_a1, &mut ctx_b1, vec![3, 4, 5]),
    );
    assert_eq!(result_0, vec![1, 2]);
    assert_eq!(result_1, vec![3, 4, 5]);

    // Two context channels + 2 lanes for context 0 + 3 lanes for context 1.
    assert_eq!(opened_a.lock().unwrap().len(), 7);
    assert_eq!(opened_b.lock().unwrap().len(), 7);

    let (result_0, result_1) = futures::join!(
        map_send_recv(&mut ctx_a0, &mut ctx_b0, vec![6, 7]),
        map_send_recv(&mut ctx_a1, &mut ctx_b1, vec![8, 9, 10]),
    );
    assert_eq!(result_0, vec![6, 7]);
    assert_eq!(result_1, vec![8, 9, 10]);
    assert_eq!(opened_a.lock().unwrap().len(), 7);
    assert_eq!(opened_b.lock().unwrap().len(), 7);

    let mut ids_a = opened_a.lock().unwrap().clone();
    let mut ids_b = opened_b.lock().unwrap().clone();
    ids_a.sort();
    ids_b.sort();
    assert_eq!(ids_a, ids_b);
    let unique: HashSet<_> = ids_a.iter().collect();
    assert_eq!(unique.len(), ids_a.len());
}

#[tokio::test]
async fn test_repeated_map_can_be_replayed() {
    let (session_0, session_1, recorded) = recording_mt_context(1024 * 1024);
    let mut recv_ctx = session_0.new_context().unwrap();
    let mut send_ctx = session_1.new_context().unwrap();

    let first_items = vec![1u32, 2, 3, 4];
    let second_items = vec![5u32, 6, 7, 8, 9];

    let received = map_send_recv(&mut send_ctx, &mut recv_ctx, first_items.clone()).await;
    assert_eq!(received, first_items);
    let keys_after_first: HashSet<Vec<u8>> =
        recorded.lock().unwrap().channels.keys().cloned().collect();

    let received = map_send_recv(&mut send_ctx, &mut recv_ctx, second_items.clone()).await;
    assert_eq!(received, second_items);
    let keys_after_second: HashSet<Vec<u8>> =
        recorded.lock().unwrap().channels.keys().cloned().collect();
    // The wider second batch reuses the first four channels and opens only
    // the fifth lane.
    assert_eq!(keys_after_first.len(), 4);
    assert_eq!(keys_after_second.len(), 5);
    assert!(keys_after_first.is_subset(&keys_after_second));

    let data = recorded.lock().unwrap().clone();
    let replay_session = replay_mt_context(data);
    let mut replay_ctx = replay_session.new_context().unwrap();
    assert_eq!(
        map_receive(&mut replay_ctx, first_items.len()).await,
        first_items
    );
    assert_eq!(
        map_receive(&mut replay_ctx, second_items.len()).await,
        second_items
    );
}

#[tokio::test]
async fn test_map_lane_open_failure_is_atomic_and_preserves_existing_lanes() {
    let (mux, _peer) = test_framed_mux(1024);
    let (mux, attempts, fail_id) = FailingMux::new(mux);
    let session = SessionBuilder::default().cooperative().build(mux).unwrap();
    let mut ctx = session.new_context().unwrap();
    let ctx_id = ctx.id().clone();

    let result = map_identity(&mut ctx, vec![1, 2]).await.unwrap();
    assert_eq!(result, vec![1, 2]);
    // Context channel + fork-0 lanes 0 and 1.
    assert_eq!(attempts.lock().unwrap().len(), 3);

    // Fail growing to 3 lanes; fork index 1 is still consumed by this call.
    *fail_id.lock().unwrap() = Some(ctx_id.child(0).child(2).as_bytes().to_vec());
    let started = Arc::new(Mutex::new(0usize));
    let failed = ctx
        .map(vec![3u32, 4, 5], {
            let started = started.clone();
            move |_ctx: &mut Context, item: u32| {
                let started = started.clone();
                Box::pin(async move {
                    *started.lock().unwrap() += 1;
                    item
                })
            }
        })
        .await;
    assert!(failed.is_err());
    assert_eq!(
        *started.lock().unwrap(),
        0,
        "no lane task may start if a lane open fails"
    );
    assert_eq!(attempts.lock().unwrap().len(), 4);

    // Existing lanes 0 and 1 remain usable, and the retry only opens lane 2.
    *fail_id.lock().unwrap() = None;
    let result = map_identity(&mut ctx, vec![3, 4, 5]).await.unwrap();
    assert_eq!(result, vec![3, 4, 5]);
    let attempts = attempts.lock().unwrap();
    assert_eq!(attempts.len(), 5);
    assert_eq!(attempts[3], attempts[4]);
    assert_eq!(attempts[4], ctx_id.child(0).child(2).as_bytes());
}

#[tokio::test]
async fn test_lane_context_join_and_nested_map_do_not_collide() {
    let (session_a, session_b, opened_a, opened_b) = counting_sessions();
    let mut ctx_a = session_a.new_context().unwrap();
    let mut ctx_b = session_b.new_context().unwrap();

    async fn outer_map(ctx: &mut Context, items: Vec<u32>) -> Vec<Vec<u32>> {
        ctx.map(items, |ctx: &mut Context, item: u32| {
            Box::pin(async move {
                let (left, right) = ctx
                    .join(
                        |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
                        |ctx: &mut Context| Box::pin(async move { ctx.id().clone() }),
                    )
                    .await
                    .unwrap();
                assert_ne!(left, right);
                ctx.map(vec![item, item + 10], |_ctx: &mut Context, x: u32| {
                    Box::pin(async move { x * 2 })
                })
                .await
                .unwrap()
            })
        })
        .await
        .unwrap()
    }

    let (result_a, result_b) = futures::join!(
        outer_map(&mut ctx_a, vec![1, 2]),
        outer_map(&mut ctx_b, vec![1, 2]),
    );
    let expected = vec![vec![2, 22], vec![4, 24]];
    assert_eq!(result_a, expected);
    assert_eq!(result_b, expected);

    // Root context + 2 outer lanes + 2 join children + 2 nested lanes per
    // outer lane.
    assert_eq!(opened_a.lock().unwrap().len(), 11);
    assert_eq!(opened_b.lock().unwrap().len(), 11);
    assert_eq!(*opened_a.lock().unwrap(), *opened_b.lock().unwrap());

    // The next outer map reuses outer lanes and nested map lanes; only the
    // fresh join children are opened.
    let (result_a, result_b) = futures::join!(
        outer_map(&mut ctx_a, vec![3, 4]),
        outer_map(&mut ctx_b, vec![3, 4]),
    );
    let expected = vec![vec![6, 26], vec![8, 28]];
    assert_eq!(result_a, expected);
    assert_eq!(result_b, expected);
    assert_eq!(opened_a.lock().unwrap().len(), 15);
    assert_eq!(opened_b.lock().unwrap().len(), 15);

    let ids = opened_a.lock().unwrap();
    let unique: HashSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len());
}

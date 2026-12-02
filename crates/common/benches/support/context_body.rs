//! Shared `Context::map` benchmark body for native and browser benches.
//!
//! Included verbatim via `#[path]` by:
//! - `crates/common/benches/context.rs`
//! - `crates/wasm-bench/benches/common/context.rs`
//!
//! Everything here is transport-agnostic and wasm-compatible. Both platforms
//! use the same in-memory duplex (`tokio::io::duplex`) as the context I/O.

use std::hint::black_box;

use futures::future::{self, BoxFuture};
use mpz_common::Context;
use serio::{SinkExt, StreamExt};
use tokio::io::duplex;
use tokio_util::compat::TokioAsyncReadCompatExt;

/// Item counts shared by the native and browser benches.
pub const ITEM_COUNTS: &[usize] = &[1, 10, 100, 1000];

const CPU_ITERS: u64 = 10_000;

/// Creates a connected pair of single-threaded contexts over an in-memory
/// duplex.
pub fn context_pair(io_buffer: usize) -> (Context, Context) {
    let (a, b) = duplex(io_buffer);
    (
        Context::new_single_threaded(a.compat()),
        Context::new_single_threaded(b.compat()),
    )
}

#[inline(never)]
fn cpu_work(seed: u64) -> u64 {
    let mut x = seed;
    for _ in 0..CPU_ITERS {
        x = black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
    }
    black_box(x)
}

/// Runs a `map` whose items do no work, isolating context dispatch overhead.
pub async fn run_empty_map(ctx: &mut Context, items: Vec<u64>) -> Vec<u64> {
    ctx.map(items, |_ctx, item| Box::pin(async move { item }))
        .await
        .unwrap()
}

/// Runs a `map` whose items do a fixed amount of CPU work.
pub async fn run_busy_map(ctx: &mut Context, items: Vec<u64>) -> Vec<u64> {
    ctx.map(items, |_ctx, item| Box::pin(async move { cpu_work(item) }))
        .await
        .unwrap()
}

fn ping<'a>(ctx: &'a mut Context, msg: u64) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        ctx.io_mut().send(msg).await.unwrap();
        let echoed: u64 = ctx.io_mut().next().await.unwrap().unwrap();
        assert_eq!(echoed, msg);
    })
}

fn pong<'a>(ctx: &'a mut Context, _msg: u64) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        let msg: u64 = ctx.io_mut().next().await.unwrap().unwrap();
        ctx.io_mut().send(msg).await.unwrap();
    })
}

/// Runs matching `map`s on both sides; every item sends one message and
/// receives its echo on the context's own I/O.
pub async fn run_pingpong_map(a: &mut Context, b: &mut Context, items: Vec<u64>) {
    let items_b = items.clone();
    let (ra, rb) = future::join(a.map(items, ping), b.map(items_b, pong)).await;
    ra.unwrap();
    rb.unwrap();
}
